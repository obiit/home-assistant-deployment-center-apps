import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from hadc_companion.file_bundle_review import prepare
from hadc_companion.file_candidate_review import CandidateError,digest
from hadc_companion.source_content_review import collect
from hadc_companion.source_graph_review import discover

class FileBundleTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        (self.root/'configuration.yaml').write_text('rest: !include prices.yaml\ntemplate: !include templates.yaml\n')
        (self.root/'prices.yaml').write_text('- resource: https://example.invalid/private\n  headers:\n    Authorization: !secret PRIVATE_CREDENTIAL\n  sensor:\n    - unique_id: raw\n      value_template: "{{ 0 }}"\n')
        (self.root/'templates.yaml').write_text('- sensor:\n    - unique_id: stable\n      state: "{{ 0 }}"\n')
        (self.root/'pyscript').mkdir();(self.root/'pyscript/example.py').write_text('  broken = 1\n')
        self.snapshot={p.relative_to(self.root).as_posix():p.read_bytes() for p in self.root.rglob('*') if p.is_file()}
        self.context=collect(self.root,include_content=True)
        files={f['relative_path']:f for f in self.context['sources']}
        def op(path,kind,**kwargs):
            f=files[path]
            return {'operation':kind,'source_id_sha256':f['source_id_sha256'],'original_sha256':f['original_sha256'],**kwargs}
        self.proposal={'schema':'hadc.file-change-proposal.v1','target_sha256':'a'*64,
            'source_graph_sha256':self.context['source_graph_sha256'],'files':[
                op('prices.yaml','EDIT_TEMPLATE_SCALARS',edits=[{'operation':'REPLACE_SCALAR','node_path':[0,'sensor',0,'value_template'],
                   'old_scalar_sha256':digest(b'{{ 0 }}'),'new_template':'{{ value_json.price }}'}]),
                op('templates.yaml','EDIT_TEMPLATE_SCALARS',edits=[{'operation':'REPLACE_SCALAR','node_path':[0,'sensor',0,'state'],
                   'old_scalar_sha256':digest(b'{{ 0 }}'),'new_template':'{{ states("sensor.raw") }}'},
                   {'operation':'ADD_AVAILABILITY','node_path':[0,'sensor',0,'availability'],'new_template':'{{ has_value("sensor.raw") }}'}]),
                op('pyscript/example.py','REPLACE_PYSCRIPT',source_text='from datetime import datetime\nx = 1\n')]}
    def tearDown(self):self.temp.cleanup()
    def test_cohesive_preview_preserves_all_sources(self):
        bundle=prepare(self.root,self.proposal,'a'*64);report=bundle.report()
        self.assertEqual(report['file_count'],3);self.assertEqual(sum(x['changed_count'] for x in report['files']),4)
        self.assertEqual(len(bundle.candidates),3)
        self.assertIn(b'!secret PRIVATE_CREDENTIAL',bundle.candidates[0].candidate_bytes)
        self.assertNotIn('PRIVATE_CREDENTIAL',json.dumps(report));self.assertNotIn('relative_path',json.dumps(report))
        for flag in ('write_authorized','rollback_authorized','atomic_transaction','ha_candidate_validated','full_backup_verified'):
            self.assertFalse(report[flag])
        self.assertEqual(self.snapshot,{p.relative_to(self.root).as_posix():p.read_bytes() for p in self.root.rglob('*') if p.is_file()})
    def test_wrong_target_graph_and_unrelated_include_drift(self):
        with self.assertRaisesRegex(CandidateError,'TARGET_MISMATCH'):prepare(self.root,self.proposal,'b'*64)
        (self.root/'configuration.yaml').write_text('rest: !include prices.yaml\ntemplate: !include templates.yaml\n# edit\n')
        with self.assertRaisesRegex(CandidateError,'SOURCE_GRAPH_CHANGED'):prepare(self.root,self.proposal,'a'*64)
    def test_malicious_or_ambiguous_proposal_blocked(self):
        for change in ('path','duplicate','secret','bad_hash','mask','unknown','import'):
            p=copy.deepcopy(self.proposal)
            if change=='path': p['files'][0]['relative_path']='secrets.yaml'
            if change=='duplicate': p['files'].append(p['files'][0])
            if change=='secret': p['files'][0]['edits'][0]['new_template']='{{ password }}'
            if change=='bad_hash': p['files'][1]['original_sha256']='b'*64
            if change=='mask':p['files'][1]['edits'][1]['new_template']='[REDACTED]'
            if change=='unknown':p['files'][0]['source_id_sha256']='b'*64
            if change=='import':p['files'][2]['source_text']='import os\n'
            with self.subTest(change=change),self.assertRaises(CandidateError):prepare(self.root,p,'a'*64)
    def test_graph_changes_during_preparation_block(self):
        first=discover(self.root)
        with patch('hadc_companion.file_bundle_review.discover',side_effect=[first,{**first,'status':'CHANGED'}]):
            with self.assertRaisesRegex(CandidateError,'SOURCE_GRAPH_CHANGED'):prepare(self.root,self.proposal,'a'*64)
