import json
import os
import tempfile
import unittest
from pathlib import Path
from hadc_companion.file_candidate_review import SourceBinding,TemplateEdit,digest,materialize_yaml
from hadc_companion.file_exchange_rehearsal import rehearse, ExchangeError

class ExchangeFixtureTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.root=Path(self.tmp.name)
        self.original=b'- resource: https://example.invalid/PRIVATE_TOKEN\n  sensor:\n    - unique_id: stable\n      value_template: "{{ 1 }}"\n'
        (self.root/'rest.yaml').write_bytes(self.original)
        self.candidate=materialize_yaml(self.root,SourceBinding('rest.yaml',digest(self.original),'REST'),
            (TemplateEdit((0,'sensor',0,'value_template'),digest(b'{{ 1 }}'),'{{ 2 }}'),))
    def tearDown(self): self.tmp.cleanup()
    def test_exact_exchange_and_two_readbacks(self):
        r=rehearse(self.candidate,self.original)
        self.assertEqual(r['status'],'FIXTURE_BYTES_VERIFIED')
        self.assertEqual(r['displaced_sha256'],digest(self.original))
        self.assertEqual(r['observed_sha256'],digest(self.candidate.candidate_bytes))
        self.assertEqual(r['events'],['INTENT_DURABLY_RECORDED','EXCHANGE_DISPATCH_INTENT','EXCHANGE_BYTES_VERIFIED'])
        self.assertFalse(r['write_authorized']); self.assertFalse(r['ha_write_performed'])
        self.assertNotIn('PRIVATE_TOKEN',json.dumps(r))
        self.assertEqual((self.root/'rest.yaml').read_bytes(),self.original)
    def test_external_race_preserves_displaced_original_and_holds(self):
        external=b'changed by external fixture writer'
        def race(parent,name):
            fd=os.open(name,os.O_WRONLY|os.O_TRUNC,dir_fd=parent)
            with os.fdopen(fd,'wb') as stream: stream.write(external)
        r=rehearse(self.candidate,self.original,_before_exchange=race)
        self.assertEqual(r['status'],'MANUAL_HOLD')
        self.assertEqual(r['displaced_sha256'],digest(external))
        self.assertTrue(r['displaced_preserved']); self.assertFalse(r['candidate_exact'])
        self.assertFalse(r['automatic_retry_authorized'])
        self.assertNotIn('EXCHANGE_BYTES_VERIFIED',r['events'])
    def test_wrong_original_rejected_before_rehearsal(self):
        with self.assertRaisesRegex(ExchangeError,'PREIMAGE_INVALID'):
            rehearse(self.candidate,b'wrong original')
