import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from hadc_companion.file_candidate_review import (SourceBinding, TemplateEdit, AvailabilityAdd, CandidateError,
    materialize_yaml, materialize_pyscript, digest)


class FileCandidateReviewTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def source(self, path, scope, text):
        p = self.root / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text.encode('utf-8'))
        return SourceBinding(path, digest(p.read_bytes()), scope)

    def edit(self, path, old, new):
        return TemplateEdit(path, digest(old.encode()), new)

    def test_rest_credentials_preserved_exactly(self):
        original = ('- resource: https://example.invalid/private\r\n  headers:\r\n'
                    '    Authorization: !secret PRIVATE_SECRET\r\n  sensor:\r\n'
                    '    - name: raw\r\n      unique_id: price_raw\r\n      value_template: "{{ 0 }}" # comment\r\n')
        b = self.source('prices.yaml','REST',original)
        result = materialize_yaml(self.root,b,(self.edit((0,'sensor',0,'value_template'),'{{ 0 }}','{{ value_json.price }}'),))
        self.assertEqual(result.candidate_bytes,original.replace('"{{ 0 }}"','"{{ value_json.price }}"').encode())
        self.assertEqual((self.root/'prices.yaml').read_bytes(), original.encode())
        self.assertNotIn('PRIVATE_SECRET',json.dumps(result.report()))
        self.assertFalse(result.report()['write_authorized'])
        self.assertFalse(result.report()['ha_candidate_validated'])

    def test_block_template_and_multiple_edits_preserve_other_bytes(self):
        original = ('template:\n  - sensor:\n      - name: current\n        unique_id: current_id\n'
                    '        state: >-\n          {{ 0 }}\n        availability: "{{ true }}"\n'
                    'pyscript:\n  allow_all_imports: false\nrest: !include rest.yaml\n')
        b = self.source('configuration.yaml','ROOT',original)
        edits = (self.edit(('template',0,'sensor',0,'state'),'{{ 0 }}','{{ states("sensor.raw") }}'),
                 self.edit(('template',0,'sensor',0,'availability'),'{{ true }}','{{ has_value("sensor.raw") }}'))
        result = materialize_yaml(self.root,b,edits)
        self.assertIn(b'        unique_id: current_id\n',result.candidate_bytes)
        self.assertTrue(result.candidate_bytes.endswith(b'pyscript:\n  allow_all_imports: false\nrest: !include rest.yaml\n'))
        self.assertEqual(result.changed_count,2)
        self.assertEqual((self.root/'configuration.yaml').read_text(),original)

    def test_add_missing_availability_and_change_state_preserves_bytes(self):
        for newline in ('\n','\r\n'):
            original = ('template:\n  - sensor:\n      - name: Price\n        unique_id: stable\n'
                        '        state: "{{ 0 }}" # existing\nrest: !include prices.yaml\n').replace('\n',newline)
            b = self.source('configuration.yaml','ROOT',original)
            prefix = ('template',0,'sensor',0)
            result = materialize_yaml(self.root,b,(
                AvailabilityAdd(prefix+('availability',),'{{ has_value("sensor.raw") }}'),
                self.edit(prefix+('state',),'{{ 0 }}','{{ states("sensor.raw") }}')))
            expected = original.replace('        state:', '        availability: '+json.dumps('{{ has_value("sensor.raw") }}')+newline+'        state:').replace('"{{ 0 }}"',json.dumps('{{ states("sensor.raw") }}'))
            self.assertEqual(result.candidate_bytes,expected.encode())
            self.assertEqual(result.changed_count,2)
            self.assertEqual((self.root/'configuration.yaml').read_bytes(),original.encode())
            self.assertFalse(result.report()['write_authorized'])

    def test_add_availability_first_key_and_rejection_cases(self):
        original = '- sensor:\n    - state: "{{ 1 }}"\n      unique_id: stable\n'
        path=(0,'sensor',0,'availability')
        b=self.source('t.yaml','TEMPLATE',original)
        result=materialize_yaml(self.root,b,(AvailabilityAdd(path,'{{ true }}'),))
        self.assertEqual(result.candidate_bytes,original.replace('- state:', '- availability: "{{ true }}"\n      state:').encode())
        for text in (original+'      availability: "{{ false }}"\n',
                     '- sensor: [{state: "{{ 1 }}"}]\n',
                     '- triggers: []\n  sensor:\n    - state: "{{ 1 }}"\n',
                     '- sensor:\n    - state: !secret value\n'):
            b=self.source('t.yaml','TEMPLATE',text)
            with self.assertRaises(CandidateError):
                materialize_yaml(self.root,b,(AvailabilityAdd(path,'{{ true }}'),))
        for bad in ((0,'sensor',0,'name'), (0,'sensor',0,'availability','x')):
            b=self.source('t.yaml','TEMPLATE',original)
            with self.assertRaises(CandidateError):
                materialize_yaml(self.root,b,(AvailabilityAdd(bad,'{{ true }}'),))
        b=self.source('r.yaml','REST','- resource: x\n  sensor:\n    - value_template: "{{ 1 }}"\n')
        with self.assertRaises(CandidateError):
            materialize_yaml(self.root,b,(AvailabilityAdd(path,'{{ true }}'),))

    def test_identity_authentication_and_wrong_hash_blocked(self):
        original = '- resource: https://example.invalid\n  sensor:\n    - unique_id: id\n      value_template: "{{ 1 }}"\n'
        b = self.source('rest.yaml','REST',original)
        for path, old, new in [((0,'resource'),'https://example.invalid','https://other.invalid'),
                               ((0,'sensor',0,'unique_id'),'id','new_id'),
                               ((0,'sensor',0,'value_template'),'{{ 9 }}','{{ 2 }}'),
                               ((0,'sensor',0,'value_template'),'{{ 1 }}','[REDACTED]'),
                               ((0,'sensor',0,'value_template'),'{{ 1 }}','__HADC_REDACTED_SECRET__')]:
            with self.assertRaises(CandidateError):
                materialize_yaml(self.root,b,(self.edit(path,old,new),))
        (self.root/'rest.yaml').write_text(original+'# external drift\n')
        with self.assertRaisesRegex(CandidateError,'SOURCE_HASH_CHANGED'):
            materialize_yaml(self.root,b,(self.edit((0,'sensor',0,'value_template'),'{{ 1 }}','{{ 2 }}'),))

    def test_ambiguous_alias_duplicate_and_unknown_tag_blocked(self):
        for text in ['- sensor: &s\n    - state: "{{ 1 }}"\n- sensor: *s\n',
                     '- sensor:\n    - state: "{{ 1 }}"\n      state: "{{ 2 }}"\n',
                     '- sensor:\n    - state: !unknown x\n']:
            b = self.source('template.yaml','TEMPLATE',text)
            with self.assertRaises(CandidateError):
                materialize_yaml(self.root,b,(self.edit((0,'sensor',0,'state'),'{{ 1 }}','{{ 3 }}'),))

    def test_symlink_hardlink_and_scope_blocked(self):
        b = self.source('a.yaml','TEMPLATE','- sensor:\n    - state: "{{ 1 }}"\n')
        os.symlink(self.root/'a.yaml', self.root/'link.yaml')
        with self.assertRaises(CandidateError):
            materialize_yaml(self.root,SourceBinding('link.yaml',b.original_sha256,'TEMPLATE'),(self.edit((0,'sensor',0,'state'),'{{ 1 }}','{{ 2 }}'),))
        os.link(self.root/'a.yaml',self.root/'hard.yaml')
        with self.assertRaises(CandidateError):
            materialize_yaml(self.root,b,(self.edit((0,'sensor',0,'state'),'{{ 1 }}','{{ 2 }}'),))
        for path in ('../a.yaml','.storage/a.yaml','secrets.yaml'):
            with self.assertRaises(CandidateError):
                SourceBinding(path,b.original_sha256,'TEMPLATE')

    def test_pyscript_no_execution_and_bounded_static_screen(self):
        b = self.source('pyscript/example.py','PYSCRIPT_CANDIDATE','  broken = 1\n')
        candidate = b'from datetime import datetime\nraise RuntimeError("PRIVATE_VALUE")\n'
        result = materialize_pyscript(self.root,b,candidate)
        self.assertEqual(result.candidate_bytes,candidate)
        self.assertNotIn('PRIVATE_VALUE',json.dumps(result.report()))
        self.assertFalse(result.report()['write_authorized'])
        self.assertEqual((self.root/'pyscript/example.py').read_bytes(),b'  broken = 1\n')
        for invalid in (b'import zoneinfo\n',b'import os\n',b'open("file")\n',b'  invalid = 1\n',b'x.__class__\n',b'from datetime import *\n'):
            with self.assertRaises(CandidateError):
                materialize_pyscript(self.root,b,invalid)

if __name__ == '__main__':
    unittest.main()
