import copy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import yaml
from hadc_companion.file_bundle_review import prepare
from hadc_companion.file_candidate_review import CandidateError, digest, _nodes
from hadc_companion.source_content_review import collect,graph_sha256
from hadc_companion.source_graph_review import discover
from hadc_companion.isolated_broker import scope
from hadc_companion.adapter_policy import assess
from hadc_companion.yaml_node_review import raw_span

class GenericYamlNodesTests(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory();self.root=Path(self.tmp.name)
        (self.root/'configuration.yaml').write_text('automation: !include routines.yaml\nrest: !include query.yaml\ninput_select: !include choices.yaml\n')
        (self.root/'routines.yaml').write_text('- id: sample\n  alias: Before\n  actions:\n    - action: light.turn_off\n      target:\n        entity_id: light.sample\n  mode: single\n')
        (self.root/'query.yaml').write_text('- resource: https://example.invalid/private\n  headers:\n    Authorization: !secret PRIVATE_NAME\n  sensor:\n    - name: Old\n      value_template: "{{ 1 }}"\n  scan_interval: 30\n')
        (self.root/'choices.yaml').write_text('sample:\n  name: Choice\n  options: [one, two]\n')
        self.target='a'*64
        self.report=collect(self.root,include_content=True)
    def tearDown(self): self.tmp.cleanup()
    def proposal(self,path,node,value):
        row=next(x for x in self.report['sources'] if x['relative_path']==path)
        text=(self.root/path).read_text();raw=raw_span(text,_nodes(text)[tuple(node)])
        return {'schema':'hadc.file-change-proposal.v1','target_sha256':self.target,'source_graph_sha256':self.report['source_graph_sha256'],
                'files':[{'operation':'REPLACE_YAML_NODES','source_id_sha256':row['source_id_sha256'],'original_sha256':row['original_sha256'],
                          'edits':[{'operation':'REPLACE_NODE','node_path':node,'original_fragment_sha256':digest(raw.encode()),'replacement_json':json.dumps(value)}]}]}
    def test_generic_mapping_list_scalar_preserve_unselected_bytes(self):
        tests=[('routines.yaml',[0,'actions'],[{'action':'light.turn_on','target':{'entity_id':'light.sample'}},{'delay':5}],b'  mode: single\n'),
               ('query.yaml',[0,'sensor'],[{'name':'New','value_template':'{{ 5 }}'},{'name':'Other','value_template':'{{ 6 }}'}],b'  headers:\n    Authorization: !secret PRIVATE_NAME\n'),
               ('choices.yaml',['sample','options'],['one','three'],b'  name: Choice\n')]
        for path,node,value,unchanged in tests:
            with self.subTest(path=path):
                file=self.root/path;before=file.read_bytes();p=self.proposal(path,node,value)
                candidate=prepare(self.root,p,self.target).candidates[0]
                self.assertIn(unchanged,candidate.candidate_bytes)
                if path=='query.yaml':
                    # No secret tag evaluation. Compare only the known selected node.
                    result=_nodes(candidate.candidate_bytes.decode());self.assertEqual(result[tuple(node)+(0,'name')].value,'New')
                else:
                    result=yaml.safe_load(candidate.candidate_bytes)
                    for part in node: result=result[part]
                    self.assertEqual(result,value)
                self.assertEqual(file.read_bytes(),before)
                self.assertEqual(candidate.policy_status,'EXACT_YAML_NODE_DIFF_NOT_HA_VALIDATED')
                self.assertFalse(candidate.report()['write_authorized'])
    def test_metadata_no_raw_or_sensitive_fragments(self):
        raw=json.dumps(self.report)
        self.assertNotIn('PRIVATE_NAME',raw);self.assertNotIn('example.invalid/private',raw)
        for file in self.report['sources']:
            for f in file['fragments']:
                if f['kind']=='YAML_NODE':
                    self.assertEqual(f['status'],'LOCAL_NODE_HASH_ONLY');self.assertNotIn('content',f)
        row=next(f for f in self.report['sources'] if f['relative_path']=='routines.yaml')
        self.assertEqual(row['scope'],'OTHER')
        self.assertTrue(any(f['node_path']==[0,'actions'] for f in row['fragments']))
    def test_new_operation_cannot_reach_writer(self):
        p=self.proposal('routines.yaml',[0,'alias'],'After')
        # Node edits can reach materialization, never unrestricted writes.
        with self.assertRaisesRegex((CandidateError,RuntimeError),'UNQUALIFIED|SCOPE_UNAVAILABLE|TEMPLATE_REQUIRED'):
            scope(self.root,p,self.target)
        with self.assertRaisesRegex(CandidateError,'UNQUALIFIED'): assess(self.root,p,self.target)
    def test_secret_include_overlap_and_bad_json_rejected(self):
        for path,node,value in [('query.yaml',[0,'headers'],{'x':'foo'}),('configuration.yaml',['automation'],'changed.yaml'),('query.yaml',[0,'resource'],'new')]:
            with self.subTest(path=path,node=node),self.assertRaises(CandidateError): prepare(self.root,self.proposal(path,node,value),self.target)
        p=self.proposal('routines.yaml',[0,'actions'],[{'action':'light.turn_on'}]);edit=p['files'][0]['edits'][0]
        for value in ['{"x":1,"x":2}','"\\u0000"','NaN','{"x":Infinity}','{"credential":"x"}','"https://example.invalid"','"!secret PRIVATE"','{"a":1e1000}']:
            q=copy.deepcopy(p);q['files'][0]['edits'][0]['replacement_json']=value
            with self.subTest(value=value),self.assertRaises(CandidateError):prepare(self.root,q,self.target)
        q=copy.deepcopy(p);q['files'][0]['edits'].append(copy.deepcopy(edit))
        with self.assertRaisesRegex(CandidateError,'OVERLAP'):prepare(self.root,q,self.target)
    def test_exact_hash_drift_and_wrong_scope(self):
        p=self.proposal('routines.yaml',[0,'alias'],'After');q=copy.deepcopy(p);q['files'][0]['edits'][0]['original_fragment_sha256']='f'*64
        with self.assertRaisesRegex(CandidateError,'HASH_CHANGED'):prepare(self.root,q,self.target)
        with self.assertRaisesRegex(CandidateError,'TARGET_MISMATCH'):prepare(self.root,p,'b'*64)
        (self.root/'choices.yaml').write_text('sample: [changed]\n')
        with self.assertRaisesRegex(CandidateError,'GRAPH_CHANGED'):prepare(self.root,p,self.target)

    def test_existing_shared_engine_can_revise_and_restore_distinct_yaml_sources_in_lab(self):
        from test_scoped_file_delivery import ArchiveSupervisor,signed
        from hadc_companion.file_checkpoint import create
        from hadc_companion.scoped_file_revision import ScopedRevision,REVIEW,EXECUTE
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        # Local test policy pins exact proposal, target and source set. Not an
        # installed app authority, HA runtime, or a proposed production policy.
        first=self.proposal('routines.yaml',[0,'actions'],[{'action':'light.turn_on'}])
        second=self.proposal('choices.yaml',['sample','options'],['one','three'])
        first['files']+=second['files']
        original={p.name:p.read_bytes() for p in self.root.glob('*.yaml')}
        bundle=prepare(self.root,first,self.target)
        candidate={c.binding.relative_path:c.candidate_bytes for c in bundle.candidates}
        key=ec.generate_private_key(ec.SECP256R1())
        spki=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        with TemporaryDirectory() as data:
            api=ArchiveSupervisor(self.root);password='generated-test-only-passphrase'
            request={'request_id':'f'*64,'password':password,'proposal':first,
                     'expected_files':[{k:f[k] for k in ('source_id_sha256','original_sha256','candidate_sha256')} for f in bundle.report()['files']]}
            create(self.root,Path(data),api,request,self.target,lambda:True)
            def local_test_policy(root,proposal,target):
                self.assertEqual(root,self.root);self.assertEqual(target,self.target);self.assertEqual(proposal,first)
            def engine():return ScopedRevision(self.root,Path(data),self.target,spki,file_policy=local_test_policy)
            def execute(kind,checkpoint):
                plan,_=engine().plan(checkpoint,first,kind)
                return engine().execute(plan,signed(key,REVIEW,plan),signed(key,EXECUTE,plan),first)
            result=execute('APPLY',request['request_id']);self.assertEqual(result['status'],'FILES_VERIFIED');self.assertFalse(result['ha_activation_verified'])
            for path,expected in candidate.items():self.assertEqual((self.root/path).read_bytes(),expected)
            self.assertEqual((self.root/'query.yaml').read_bytes(),original['query.yaml'])
            engine().restore_checkpoint('1'*64,result['revision'],first,password,api,lambda:True)
            restored=execute('RESTORE','1'*64);self.assertEqual(restored['status'],'FILES_VERIFIED')
            self.assertEqual(original,{p.name:p.read_bytes() for p in self.root.glob('*.yaml')})
            self.assertEqual(api.calls,2)

    def test_independent_source_lineages_and_restore_after_other_apply(self):
        from test_scoped_file_delivery import ArchiveSupervisor,signed
        from hadc_companion.file_checkpoint import create
        from hadc_companion.scoped_file_revision import ScopedRevision,REVIEW,EXECUTE
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from contextlib import closing
        original={p.name:p.read_bytes() for p in self.root.glob('*.yaml')}
        key=ec.generate_private_key(ec.SECP256R1())
        spki=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        api=ArchiveSupervisor(self.root);password='generated-test-only-passphrase'
        first=self.proposal('routines.yaml',[0,'alias'],'After')
        with TemporaryDirectory() as data:
            def engine(mode=True):
                # Isolated fixture only: production broker still uses v1 and its strict policy.
                return ScopedRevision(self.root,Path(data),self.target,spki,file_policy=lambda *args:None,independent_sources=mode)
            def checkpoint(proposal,request):
                bundle=prepare(self.root,proposal,self.target)
                create(self.root,Path(data),api,{'request_id':request,'password':password,'proposal':proposal,
                    'expected_files':[{k:f[k] for k in ('source_id_sha256','original_sha256','candidate_sha256')} for f in bundle.report()['files']]},self.target,lambda:True)
            def execute(proposal,request,kind='APPLY',mode=True):
                p,_=engine(mode).plan(request,proposal,kind)
                result=engine(mode).execute(p,signed(key,REVIEW,p),signed(key,EXECUTE,p),proposal)
                self.assertEqual(result['status'],'FILES_VERIFIED')
                self.assertFalse(result['ha_activation_verified'])
                return p,result
            checkpoint(first,'1'*64);p1,r1=execute(first,'1'*64)
            self.report=collect(self.root,include_content=True)
            second=self.proposal('choices.yaml',['sample','options'],['three','four'])
            checkpoint(second,'2'*64);p2,r2=execute(second,'2'*64)
            self.assertEqual(p1['parent'],'0'*64);self.assertEqual(p2['parent'],'0'*64)
            self.assertNotEqual(p1['source_scope'],p2['source_scope'])
            self.assertEqual(p1['schema'],'hadc.scoped-revision.v2')
            second_bytes=(self.root/'choices.yaml').read_bytes()
            # A legacy consumer cannot silently select a global parent.
            with self.assertRaisesRegex(CandidateError,'LINEAGE_MODE_CHANGED'):
                engine(False).plan('2'*64,second,'APPLY')
            self.report=collect(self.root,include_content=True)
            overlap=self.proposal('routines.yaml',[0,'alias'],'Again')
            overlap['files']+=self.proposal('choices.yaml',['sample','options'],['five'])['files']
            checkpoint(overlap,'3'*64)
            with self.assertRaisesRegex(CandidateError,'SCOPE_OVERLAP'):
                engine().plan('3'*64,overlap,'APPLY')
            engine().restore_checkpoint('4'*64,r1['revision'],first,password,api,lambda:True)
            restored,rr=execute(first,'4'*64,'RESTORE')
            self.assertEqual(restored['parent'],r1['revision'])
            self.assertEqual((self.root/'routines.yaml').read_bytes(),original['routines.yaml'])
            self.assertEqual((self.root/'choices.yaml').read_bytes(),second_bytes)
            with self.assertRaisesRegex(CandidateError,'PARENT_MISMATCH'):
                engine().restore_checkpoint('5'*64,r1['revision'],first,password,api,lambda:True)
            engine().restore_checkpoint('6'*64,r2['revision'],second,password,api,lambda:True)
            execute(second,'6'*64,'RESTORE')
            self.assertEqual(original,{p.name:p.read_bytes() for p in self.root.glob('*.yaml')})
            # Tampering with the mutable source index cannot hide ownership.
            with closing(engine().journal.connect()) as db:
                db.execute("UPDATE revision_files SET source=? WHERE revision=?",('f'*64,r1['revision']))
                with self.assertRaisesRegex(CandidateError,'LINEAGE_INTEGRITY_FAILED'):
                    engine()._source_head(db,[first['files'][0]['source_id_sha256']])

    def test_checkpoint_receipt_missing_source_cannot_authorize_partial_revision(self):
        from test_scoped_file_delivery import ArchiveSupervisor
        from hadc_companion.file_checkpoint import create
        from hadc_companion.scoped_file_revision import ScopedRevision
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from contextlib import closing
        p=self.proposal('routines.yaml',[0,'alias'],'After')
        p['files']+=self.proposal('choices.yaml',['sample','options'],['three'])['files']
        bundle=prepare(self.root,p,self.target)
        key=ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        original={f.name:f.read_bytes() for f in self.root.glob('*.yaml')}
        with TemporaryDirectory() as data:
            request='a'*64
            create(self.root,Path(data),ArchiveSupervisor(self.root),{'request_id':request,'password':'generated-test-only-passphrase','proposal':p,
                   'expected_files':[{k:f[k] for k in ('source_id_sha256','original_sha256','candidate_sha256')} for f in bundle.report()['files']]},self.target,lambda:True)
            engine=ScopedRevision(self.root,Path(data),self.target,key,file_policy=lambda *args:None)
            with closing(engine.journal.connect()) as db:
                receipt=json.loads(db.execute('SELECT receipt FROM checkpoints WHERE request=?',(request,)).fetchone()[0]);receipt['files'].pop()
                db.execute('UPDATE checkpoints SET receipt=? WHERE request=?',(json.dumps(receipt),request))
            with self.assertRaisesRegex(CandidateError,'CHECKPOINT_CONTENT_MISMATCH'):
                engine.plan(request,p,'APPLY')
        self.assertEqual(original,{f.name:f.read_bytes() for f in self.root.glob('*.yaml')})

    def test_escaped_sensitive_original_is_not_offered_or_replaced(self):
        path=self.root/'choices.yaml';path.write_text('sample: "\\x73ecret"\n')
        self.report=collect(self.root,include_content=True)
        row=next(x for x in self.report['sources'] if x['relative_path']=='choices.yaml')
        self.assertFalse(any(f['kind']=='YAML_NODE' for f in row['fragments']))
        with self.assertRaisesRegex(CandidateError,'ORIGINAL_DENIED'):prepare(self.root,self.proposal('choices.yaml',['sample'],'new'),self.target)
