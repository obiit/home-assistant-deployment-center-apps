import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from hadc_companion.source_content_review import collect
from hadc_companion.file_candidate_review import CandidateError,digest

class SourceContentTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.root=Path(self.tmp.name)
        self.write('configuration.yaml','rest: !include rest.yaml\ntemplate: !include_dir_merge_list templates\n')
        self.write('rest.yaml','- resource: https://example.invalid/NEVER_EXPORT\n  headers:\n    Authorization: !secret DO_NOT_SHARE\n  sensor:\n    - unique_id: stable\n      value_template: "{{ value_json.price }}"\n')
        self.write('templates/prices.yaml','- sensor:\n    - name: Price\n      state: "{{ 0 }}"\n      availability: "{{ secret_token }}"\n')
        self.write('pyscript/broken.py','    x = 2\n')
        self.write('pyscript/private.py','password = "NEVER_EXPORT_SECRET"\n')
        self.write('secrets.yaml','DO_NOT_SHARE: NEVER_EXPORT_SECRET\n')
    def tearDown(self): self.tmp.cleanup()
    def write(self,p,v):
        f=self.root/p; f.parent.mkdir(parents=True,exist_ok=True);f.write_text(v,encoding='utf-8')
    def test_default_metadata_only(self):
        report=collect(self.root); raw=json.dumps(report)
        self.assertEqual(report['included_content_bytes'],0)
        self.assertNotIn('"content":',raw); self.assertNotIn('NEVER_EXPORT',raw)
        self.assertFalse(report['ai_export_authorized']);self.assertFalse(report['write_authorized'])
    def test_explicit_preview_preserves_exact_safe_fragments_and_blocks_sensitive(self):
        r=collect(self.root,include_content=True); raw=json.dumps(r)
        files={f['relative_path']:f for f in r['sources']}
        f=files['rest.yaml']['fragments'][0]
        self.assertEqual(f['content'],'{{ value_json.price }}'); self.assertEqual(f['node_path'],[0,'sensor',0,'value_template'])
        self.assertEqual(f['original_fragment_sha256'],digest(f['content'].encode()))
        self.assertEqual(files['pyscript/broken.py']['fragments'][0]['content'],'    x = 2\n')
        self.assertEqual(files['pyscript/private.py']['fragments'][0]['status'],'SENSITIVE_FRAGMENT_WITHHELD')
        # Do not present raw credentials or omitted content as editable values.
        self.assertNotIn('NEVER_EXPORT',raw);self.assertNotIn('DO_NOT_SHARE',raw)
        self.assertFalse(r['automatic_secret_detection_complete'])
        self.assertFalse(r['ai_export_authorized'])
    def test_missing_availability_exported_as_metadata_not_fake_value(self):
        self.write('templates/new.yaml','- sensor:\n    - name: Test\n      state: "{{ 1 }}"\n')
        for include in (False,True):
            r=collect(self.root,include_content=include)
            row=next(x for x in r['sources'] if x['relative_path']=='templates/new.yaml')
            f=next(x for x in row['fragments'] if x['kind']=='YAML_TEMPLATE_AVAILABILITY_ABSENT')
            self.assertEqual(f['node_path'],[0,'sensor',0,'availability'])
            self.assertEqual(f['status'],'ABSENT_ADD_CANDIDATE')
            self.assertEqual(f['bytes'],0)
            self.assertEqual(f['original_fragment_sha256'],digest(b''))
            self.assertNotIn('content',f)
            self.assertFalse(r['write_authorized'])

    def test_graph_change_blocks_review(self):
        from hadc_companion.source_graph_review import discover
        first=discover(self.root)
        with patch('hadc_companion.source_content_review.discover',side_effect=[first,{**first,'status':'DIFFERENT'}]):
            with self.assertRaisesRegex(CandidateError,'GRAPH_CHANGED'): collect(self.root)
