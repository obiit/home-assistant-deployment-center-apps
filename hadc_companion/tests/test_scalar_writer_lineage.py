"""Exercise the production scalar broker with real files and signatures.
Only the Supervisor transport and encrypted archive verification are doubles.
"""
import base64
import copy
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from hadc_companion.file_checkpoint import create
from hadc_companion.file_bundle_review import prepare
from hadc_companion.file_candidate_review import digest, CandidateError
from hadc_companion.source_content_review import graph_sha256
from hadc_companion.source_graph_review import discover
from hadc_companion.scalar_writer import operate
from hadc_companion.scoped_file_revision import REVIEW, EXECUTE

class FixtureSupervisor:
    def __init__(self,root):self.root=root
    def create_full_backup(self,name,password,*,binding):
        self.snapshot={p.relative_to(self.root).as_posix():p.read_bytes() for p in self.root.rglob('*') if p.is_file() and p.suffix in {'.yaml','.py'}}
        self.archive=b'TEST ONLY '+binding['request'].encode()
        self.detail={'slug':'fixture'+binding['request'][:16],'type':'full','protected':True,'compressed':True,
                     'date':datetime.now(timezone.utc).isoformat(),'extra':{'hadc':binding},
                     'homeassistant':'2026.11.3','homeassistant_exclude_database':False,'size_bytes':len(self.archive)}
        return {'slug':self.detail['slug']}
    def get_backup_evidence_metadata(self,slug):return copy.deepcopy(self.detail)
    def open_download(self,slug,timeout=60):return io.BytesIO(self.archive)
    def verify_fixture(self,stream,password,slug,binding,originals,check):
        check();stream.seek(0)
        assert stream.read()==self.archive and slug==self.detail['slug'] and binding==self.detail['extra']['hadc']
        assert all((p not in self.snapshot if v is None else self.snapshot[p]==v) for p,v in originals.items())
        return self.detail['homeassistant']

class ScalarWriterLineageTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)/'config';self.root.mkdir();self.data=Path(tmp.name)/'data';self.data.mkdir()
        (self.root/'hadc-managed').mkdir()
        (self.root/'configuration.yaml').write_text('template: !include_dir_merge_list hadc-managed/\n')
        self.paths={n:self.root/f'hadc-managed/{n}.yaml' for n in ('alpha','beta')}
        for n,p in self.paths.items():p.write_text(f"- sensor:\n  - name: {n}\n    unique_id: {n}_measurement\n    state: '{{{{ 2 }}}}'\n")
        self.originals={n:p.read_bytes() for n,p in self.paths.items()}
        self.ids={n:digest(f'TEMPLATE\nhadc-managed/{n}.yaml'.encode()) for n in self.paths}
        self.extended=True;self.approved=[self.ids['alpha']];self.target='a'*64;self.mount='c'*64;self.password='test-only-backup-password'
        self.key=ec.generate_private_key(ec.SECP256R1());self.spki=self.key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        self.api=FixtureSupervisor(self.root)
        self.archive_verifier=patch('hadc_companion.file_checkpoint.verify_archive',self.api.verify_fixture)
        self.archive_verifier.start();self.addCleanup(self.archive_verifier.stop)
    def proposal(self,names):
        return {'schema':'hadc.file-change-proposal.v1','target_sha256':self.target,'source_graph_sha256':graph_sha256(discover(self.root)),
                'files':[{'operation':'EDIT_TEMPLATE_SCALARS','source_id_sha256':self.ids[n], 'original_sha256':digest(self.paths[n].read_bytes()),
                          'edits':[{'operation':'REPLACE_SCALAR','node_path':[0,'sensor',0,'state'],'old_scalar_sha256':digest(b'{{ 2 }}'),'new_template':'{{ 3 }}'}]} for n in names]}
    def invoke(self,action,call,scoped=True):
        return operate(self.root,self.data,self.target,self.spki,self.mount,action,{'lineage':'scoped-v2',**call} if scoped else call,lambda:True,self.api,lambda:list(self.approved),lambda:self.extended)
    def backup(self,p,request):
        files=prepare(self.root,p,self.target).report()['files']
        return create(self.root,self.data,self.api,{'request_id':request,'password':self.password,'proposal':p,'expected_files':[{k:f[k] for k in ('source_id_sha256','original_sha256','candidate_sha256')} for f in files]},self.target,lambda:True)
    def apply(self,request,scoped=True):
        p=self.invoke('plan',request,scoped);wire=base64.b64decode(p['wire'])
        def sign(prefix):
            r,s=decode_dss_signature(self.key.sign(prefix+wire,ec.ECDSA(hashes.SHA256())))
            return base64.b64encode(r.to_bytes(32,'big')+s.to_bytes(32,'big')).decode()
        return self.invoke('execute',{**request,'wire':p['wire'],'review':sign(REVIEW),'consent':sign(EXECUTE)},scoped)
    def install(self,n,request,scoped=True):
        p=self.proposal([n]);self.backup(p,request);r=self.apply({'proposal':p,'kind':'APPLY','checkpoint':request},scoped)
        self.assertEqual(r['status'],'FILES_VERIFIED');return p,r
    def create_proposal(self, name='new_display'):
        from hadc_companion.file_candidate_review import absent_hash
        relative=f'hadc-managed/{name}.yaml';source=digest(('TEMPLATE\n'+relative).encode())
        return {'schema':'hadc.file-change-proposal.v1','target_sha256':self.target,
                'source_graph_sha256':graph_sha256(discover(self.root)),'files':[{
                    'operation':'CREATE_TEMPLATE_FILE','source_id_sha256':source,'original_sha256':absent_hash(source),
                    'relative_path':relative,'source_text':f"- sensor:\n  - name: New display\n    unique_id: {name}_measurement\n    state: '{{{{ 7 }}}}'\n"}]}
    def test_create_template_file_and_selective_restore_with_later_group(self):
        p=self.create_proposal();op=p['files'][0];path=self.root/op['relative_path'];self.approved.append(op['source_id_sha256'])
        receipt=self.backup(p,'1'*64)
        self.assertEqual(receipt['files'][0]['original_sha256'],op['original_sha256'])
        self.assertNotIn(op['relative_path'],self.api.snapshot)
        req={'proposal':p,'kind':'APPLY','checkpoint':'1'*64}
        plan=self.invoke('plan',req)
        self.assertEqual(plan['effects'],[['new_display_measurement','absent','n|7']])
        self.assertEqual(json.loads(base64.b64decode(plan['wire']))['presence'],[['ABSENT','PRESENT']])
        a=self.apply(req);self.assertEqual(a['status'],'FILES_VERIFIED');self.assertFalse(a['ha_activation_verified'])
        self.assertEqual(path.read_text(),op['source_text'])
        _,b=self.install('alpha','2'*64);later=self.paths['alpha'].read_bytes()
        self.invoke('recovery-backup',{'request':'3'*64,'parent':a['revision'],'proposal':p,'password':self.password})
        req={'proposal':p,'kind':'RESTORE','checkpoint':'3'*64};plan=self.invoke('plan',req)
        self.assertEqual(plan['effects'],[['new_display_measurement','n|7','absent']])
        self.assertEqual(json.loads(base64.b64decode(plan['wire']))['presence'],[['PRESENT','ABSENT']])
        r=self.apply(req);self.assertEqual(r['status'],'FILES_VERIFIED');self.assertFalse(path.exists())
        self.assertEqual(self.paths['alpha'].read_bytes(),later)
        self.assertEqual(self.paths['beta'].read_bytes(),self.originals['beta'])
        self.assertTrue(self.invoke('history',{})['revisions'][0]['head_sources_match'])
    def test_mixed_create_update_restore_preserves_unrelated_group(self):
        self.mixed_restore_case()

    def test_encrypted_mixed_create_update_restore_preserves_unrelated_group(self):
        from test_scoped_file_delivery import ArchiveSupervisor
        self.archive_verifier.stop()
        self.api=ArchiveSupervisor(self.root,directory_entries=True)
        self.mixed_restore_case()

    def test_encrypted_create_refuses_backup_without_explicit_parent(self):
        from test_scoped_file_delivery import ArchiveSupervisor
        self.archive_verifier.stop()
        self.api=ArchiveSupervisor(self.root,directory_entries=False)
        proposal=self.create_proposal()
        self.approved.append(proposal['files'][0]['source_id_sha256'])
        with self.assertRaisesRegex(CandidateError,'BACKUP_ABSENCE_PARENT_UNPROVEN'):
            self.backup(proposal,'1'*64)
        self.assertFalse((self.root/proposal['files'][0]['relative_path']).exists())

    def mixed_restore_case(self):
        # Two new files, existing template, REST and Pyscript in one signed cohort.
        rest=self.add_rest(); script=self.add_pyscript()
        original_rest,original_script=rest.read_bytes(),script.read_bytes()
        p=self.proposal(['alpha'])
        creates=[self.create_proposal(name)['files'][0] for name in ('new_one','new_two')]
        p['files']+=creates+self.rest_proposal(rest,[0,'sensor',0,'value_template'],'{{ 3 }}')['files']+self.pyscript_proposal(script,'state.set("pyscript.status_demo_value", 7)\n')['files']
        self.approved.extend(op['source_id_sha256'] for op in creates)
        self.backup(p,'1'*64)
        req={'proposal':p,'kind':'APPLY','checkpoint':'1'*64}
        plan=self.invoke('plan',req); signed=json.loads(base64.b64decode(plan['wire']))
        expected_ids={op['source_id_sha256'] for op in creates}
        self.assertEqual(len(plan['effects']),5)
        self.assertEqual({row[0] for row,states in zip(signed['files'],signed['presence']) if states==['ABSENT','PRESENT']},expected_ids)
        self.assertEqual(signed['presence'].count(['PRESENT','PRESENT']),3)
        a=self.apply(req); self.assertEqual(a['status'],'FILES_VERIFIED');self.assertFalse(a['ha_activation_verified'])
        for op in creates:self.assertEqual((self.root/op['relative_path']).read_text(),op['source_text'])
        self.assertIn(b'{{ 3 }}',self.paths['alpha'].read_bytes());self.assertNotEqual(rest.read_bytes(),original_rest);self.assertNotEqual(script.read_bytes(),original_script)
        self.approved.append(self.ids['beta']);self.install('beta','2'*64);later=self.paths['beta'].read_bytes()
        self.invoke('recovery-backup',{'request':'3'*64,'parent':a['revision'],'proposal':p,'password':self.password})
        req={'proposal':p,'kind':'RESTORE','checkpoint':'3'*64};plan=self.invoke('plan',req);inverse=json.loads(base64.b64decode(plan['wire']))
        self.assertEqual({row[0] for row,states in zip(inverse['files'],inverse['presence']) if states==['PRESENT','ABSENT']},expected_ids)
        self.assertEqual(inverse['presence'].count(['PRESENT','PRESENT']),3)
        self.assertEqual([row[0] for row in inverse['files']],list(reversed([row[0] for row in signed['files']])))
        self.assertEqual(self.apply(req)['status'],'FILES_VERIFIED')
        for op in creates:self.assertFalse((self.root/op['relative_path']).exists())
        self.assertEqual(self.paths['alpha'].read_bytes(),self.originals['alpha'])
        self.assertEqual(rest.read_bytes(),original_rest);self.assertEqual(script.read_bytes(),original_script)
        self.assertEqual(self.paths['beta'].read_bytes(),later)
        self.assertTrue(self.invoke('history',{})['revisions'][0]['head_sources_match'])

    def test_mixed_create_duplicate_ids_and_duplicate_outputs_denied(self):
        p=self.create_proposal('new_one');op=p['files'][0]
        p['files'].append(copy.deepcopy(op))
        with self.assertRaises(CandidateError):prepare(self.root,p,self.target)
        other=self.create_proposal('new_two')['files'][0]
        other['source_text']=other['source_text'].replace('new_two_measurement','new_one_measurement')
        p['files'][1]=other
        with self.assertRaisesRegex(CandidateError,'SCOPE_RUNTIME_NOT_UNIQUE'):prepare(self.root,p,self.target)
        self.assertFalse((self.root/op['relative_path']).exists())

    def test_mixed_create_signed_presence_must_match_each_file(self):
        p=self.proposal(['alpha']);op=self.create_proposal()['files'][0]
        p['files'].append(op);self.approved.append(op['source_id_sha256']);self.backup(p,'1'*64)
        req={'proposal':p,'kind':'APPLY','checkpoint':'1'*64}
        plan=self.invoke('plan',req);signed=json.loads(base64.b64decode(plan['wire']))
        from hadc_companion.file_bundle_review import canonical
        for states in (list(reversed(signed['presence'])),[['PRESENT','PRESENT']]*2,[['ABSENT','PRESENT']]*2):
            bad=copy.deepcopy(signed);bad['presence']=states;wire=canonical(bad)
            def sign(prefix):
                a,b=decode_dss_signature(self.key.sign(prefix+wire,ec.ECDSA(hashes.SHA256())))
                return base64.b64encode(a.to_bytes(32,'big')+b.to_bytes(32,'big')).decode()
            with self.assertRaisesRegex(CandidateError,'REVISION_SIGNED_SCOPE_CHANGED'):
                self.invoke('execute',{**req,'wire':base64.b64encode(wire).decode(),'review':sign(REVIEW),'consent':sign(EXECUTE)})
        self.assertEqual(self.paths['alpha'].read_bytes(),self.originals['alpha'])
        self.assertFalse((self.root/op['relative_path']).exists())
        self.assertEqual(self.apply(req)['status'],'FILES_VERIFIED')

    def test_mixed_create_partial_failure_is_held_without_automatic_retry(self):
        p=self.proposal(['alpha']);op=self.create_proposal()['files'][0]
        p['files'].append(op);self.approved.append(op['source_id_sha256']);self.backup(p,'1'*64)
        req={'proposal':p,'kind':'APPLY','checkpoint':'1'*64}
        signed=json.loads(base64.b64decode(self.invoke('plan',req)['wire']))
        # Fail after the first actual file mutation, in either ordering.
        from hadc_companion.file_exchange_rehearsal import _move_absent,_exchange
        count=0
        def dispatch(fn):
            def run(*args):
                nonlocal count
                count+=1
                if count==2:raise CandidateError('FIXTURE_INTERRUPTED')
                return fn(*args)
            return run
        with patch('hadc_companion.scoped_file_revision._move_absent',dispatch(_move_absent)),patch('hadc_companion.scoped_file_revision._exchange',dispatch(_exchange)):
            result=self.apply(req)
        self.assertEqual(count,2);self.assertEqual(result['status'],'MANUAL_HOLD')
        self.assertEqual([row['status'] for row in result['files']],['VERIFIED','DISPATCHED'])
        path=self.root/op['relative_path']
        if signed['files'][0][0]==op['source_id_sha256']:
            self.assertTrue(path.exists());self.assertEqual(self.paths['alpha'].read_bytes(),self.originals['alpha'])
        else:
            self.assertFalse(path.exists());self.assertIn(b'{{ 3 }}',self.paths['alpha'].read_bytes())
        with self.assertRaises(CandidateError):self.invoke('plan',req)
        with self.assertRaises(CandidateError):self.invoke('recovery-backup',{'request':'2'*64,'parent':result['revision'],'proposal':p,'password':self.password})

    def test_create_template_rejects_bad_scope_and_occupied_path(self):
        from hadc_companion.adapter_policy import assess
        from hadc_companion.file_candidate_review import absent_hash
        p=self.create_proposal();op=p['files'][0];self.approved.append(op['source_id_sha256'])
        for mutate in (lambda x:x.update(original_sha256=digest(b'')),
                       lambda x:x.update(relative_path='../bad.yaml'),
                       lambda x:x.update(source_text=x['source_text'].replace('new_display_measurement','alpha_measurement')),
                       lambda x:x.update(source_text=x['source_text']+'    icon: mdi:test\n'),
                       lambda x:x.update(source_text=x['source_text'].replace('{{ 7 }}','{{ states.sensor.sample.attributes.value }}'))):
            bad=copy.deepcopy(p);mutate(bad['files'][0])
            with self.assertRaises(CandidateError):assess(self.root,bad,self.target,allow_extended=True)
        with self.assertRaises(CandidateError):assess(self.root,p,self.target,allow_extended=False)
        occupied=self.root/op['relative_path'];occupied.write_bytes(b'')
        p['source_graph_sha256']=graph_sha256(discover(self.root))
        with self.assertRaises(CandidateError):prepare(self.root,p,self.target)
        occupied.unlink();occupied.symlink_to(self.paths['alpha'])
        p['source_graph_sha256']=graph_sha256(discover(self.root))
        with self.assertRaises(CandidateError):prepare(self.root,p,self.target)
        self.assertEqual(self.paths['alpha'].read_bytes(),self.originals['alpha'])
    def test_create_no_clobber_and_no_retry_on_race(self):
        p=self.create_proposal();op=p['files'][0];self.approved.append(op['source_id_sha256'])
        path=self.root/op['relative_path'];self.backup(p,'1'*64)
        req={'proposal':p,'kind':'APPLY','checkpoint':'1'*64}
        from hadc_companion.file_exchange_rehearsal import _move_absent
        def race(parent,stage,name):
            path.write_bytes(b'foreign bytes')
            return _move_absent(parent,stage,name)
        with patch('hadc_companion.scoped_file_revision._move_absent',race):
            result=self.apply(req)
        self.assertEqual(result['status'],'MANUAL_HOLD')
        self.assertEqual(path.read_bytes(),b'foreign bytes')
        with self.assertRaises(CandidateError):self.invoke('plan',req)
    def test_create_requires_exact_enrolment_and_scoped_mode(self):
        p=self.create_proposal();self.backup(p,'1'*64);req={'proposal':p,'kind':'APPLY','checkpoint':'1'*64}
        with self.assertRaises(CandidateError):self.invoke('plan',req)
        self.approved.append(p['files'][0]['source_id_sha256'])
        with self.assertRaises(CandidateError):self.invoke('plan',req,False)
        self.extended=False
        with self.assertRaises(CandidateError):self.invoke('plan',req)
        self.assertFalse((self.root/p['files'][0]['relative_path']).exists())
    def test_scoped_restore_preserves_later_group(self):
        p,a=self.install('alpha','1'*64)
        self.approved.append(self.ids['beta'])
        _,b=self.install('beta','2'*64)
        self.assertNotEqual(a['source_scope'],b['source_scope'])
        before=self.paths['beta'].read_bytes();self.assertIn(b'{{ 3 }}',before)
        self.assertEqual([x['revision'] for x in self.invoke('history',{})['revisions']],[b['revision'],a['revision']])
        cp='3'*64;recovery={'request':cp,'parent':a['revision'],'proposal':p,'password':self.password}
        self.approved.remove(self.ids['alpha'])
        with self.assertRaises(CandidateError):self.invoke('recovery-backup',recovery)
        self.approved.append(self.ids['alpha']);self.invoke('recovery-backup',recovery)
        req={'proposal':p,'kind':'RESTORE','checkpoint':cp};r=self.apply(req)
        self.assertEqual(r['status'],'FILES_VERIFIED');self.assertEqual(r['parent'],a['revision'])
        self.assertEqual(self.paths['alpha'].read_bytes(),self.originals['alpha']);self.assertEqual(self.paths['beta'].read_bytes(),before)
        history=self.invoke('history',{})['revisions'];self.assertEqual(len(history),3);self.assertTrue(history[0]['head_sources_match'])
        with self.assertRaises(CandidateError):self.apply(req)
        with self.assertRaises(CandidateError):self.invoke('history',{},False)
        self.mount='d'*64
        with self.assertRaises(CandidateError):self.invoke('history',{})
    def test_legacy_not_migrated(self):
        self.install('alpha','1'*64,False)
        self.assertEqual(self.invoke('history',{})['schema'],'hadc.scalar-history.v1')
        self.assertEqual(self.invoke('history',{},False)['schema'],'hadc.scalar-history.v1')
    def test_duplicate_identity_rejected_before_dispatch(self):
        self.paths['beta'].write_bytes(self.paths['beta'].read_bytes().replace(b'beta_measurement',b'alpha_measurement'))
        p=self.proposal(['alpha']);self.backup(p,'1'*64)
        with self.assertRaisesRegex(CandidateError,'SCOPE_RUNTIME_IDENTITY_UNCONFIRMED'):
            self.invoke('plan',{'proposal':p,'kind':'APPLY','checkpoint':'1'*64})
        self.assertEqual(self.paths['alpha'].read_bytes(),self.originals['alpha'])
    def test_triggered_sensor_rejected(self):
        self.paths['alpha'].write_bytes(self.originals['alpha'].replace(b'- sensor:',b'- triggers: []\n  sensor:'))
        p=self.proposal(['alpha']);self.backup(p,'1'*64)
        with self.assertRaisesRegex(CandidateError,'SCOPE_TRIGGERED_TEMPLATE_UNQUALIFIED'):
            self.invoke('plan',{'proposal':p,'kind':'APPLY','checkpoint':'1'*64})
    def test_foreign_drift_rejected(self):
        p,a=self.install('alpha','1'*64)
        self.paths['beta'].write_bytes(self.originals['beta']+b'# external\n')
        with self.assertRaisesRegex(CandidateError,'DRIFT'):
            self.invoke('recovery-backup',{'request':'2'*64,'parent':a['revision'],'proposal':p,'password':self.password})
    def test_partial_source_group_overlap_rejected(self):
        self.approved.append(self.ids['beta'])
        p=self.proposal(['alpha','beta']);self.backup(p,'1'*64)
        installed=self.apply({'proposal':p,'kind':'APPLY','checkpoint':'1'*64})
        self.assertEqual(installed['status'],'FILES_VERIFIED')
        next_p=self.proposal(['alpha'])
        next_p['files'][0]['edits'][0]['old_scalar_sha256']=digest(b'{{ 3 }}')
        next_p['files'][0]['edits'][0]['new_template']='{{ 4 }}'
        self.backup(next_p,'2'*64)
        with self.assertRaisesRegex(CandidateError,'REVISION_SOURCE_SCOPE_OVERLAP'):
            self.invoke('plan',{'proposal':next_p,'kind':'APPLY','checkpoint':'2'*64})
        self.assertIn(b'{{ 3 }}',self.paths['alpha'].read_bytes())
    def test_nonlist_include_rejected(self):
        self.paths['beta'].write_text('sensor: []\n')
        p=self.proposal(['alpha']);self.backup(p,'1'*64)
        with self.assertRaisesRegex(CandidateError,'SCOPE_INCLUDE_LIST_REQUIRED'):
            self.invoke('plan',{'proposal':p,'kind':'APPLY','checkpoint':'1'*64})

    def add_rest(self,template='{{ 2 }}'):
        path=self.root/'rest.yaml'
        with (self.root/'configuration.yaml').open('a') as f:f.write('rest: !include rest.yaml\n')
        path.write_text('- resource: https://example.invalid/data\n  method: GET\n  scan_interval: 30\n  headers:\n    Authorization: !secret rest_credential\n  sensor:\n    - name: Reading\n      unique_id: external_reading\n      value_template: '+json.dumps(template)+'\n')
        self.approved.append(digest(b'REST\nrest.yaml'))
        return path

    def rest_proposal(self,path,node,value):
        from hadc_companion.file_candidate_review import _nodes
        from hadc_companion.yaml_node_review import raw_span
        text=path.read_text();raw=raw_span(text,_nodes(text)[tuple(node)])
        p=self.proposal([])
        p['files']=[{'operation':'REPLACE_YAML_NODES','source_id_sha256':digest(b'REST\nrest.yaml'),
                     'original_sha256':digest(path.read_bytes()),'edits':[{'operation':'REPLACE_NODE','node_path':node,
                     'original_fragment_sha256':digest(raw.encode()),'replacement_json':json.dumps(value)}]}]
        return p

    def add_pyscript(self,source='state.set("pyscript.status_demo_value", 2)\n'):
        (self.root/'pyscript').mkdir(exist_ok=True)
        path=self.root/'pyscript/status_demo.py';path.write_text(source)
        self.approved.append(digest(b'PYSCRIPT_CANDIDATE\npyscript/status_demo.py'))
        return path

    def pyscript_proposal(self,path,source):
        p=self.proposal([])
        p['files']=[{'operation':'REPLACE_PYSCRIPT','source_id_sha256':digest(b'PYSCRIPT_CANDIDATE\npyscript/status_demo.py'),
                     'original_sha256':digest(path.read_bytes()),'source_text':source}]
        return p

    def test_rest_append_signed_apply_and_selective_restore(self):
        self._rest_append_roundtrip(False)

    def test_graphql_append_signed_apply_and_selective_restore(self):
        self._rest_append_roundtrip(True)

    def _rest_append_roundtrip(self,graphql):
        from hadc_companion.adapter_policy import REST_APPEND_POLICY, REST_GRAPHQL_APPEND_POLICY
        original_sensor={'name':'Reading','unique_id':'external_reading',
                         'value_template':'{{ value_json.temperature }}','json_attributes':['temperature','humidity']}
        added={'name':'Reading doubled','unique_id':'new_reading',
               'value_template':'{{ value_json.temperature | float(0) * 2 }}','json_attributes':['temperature']}
        if graphql:
            original_sensor.update(value_template='{{ value_json.data.viewer.homes[0].price }}',json_attributes=['data'])
            added.update(value_template='{{ value_json.data.viewer.homes[0].price | float(0) * 2 }}',json_attributes=['data'])
        path=self.add_rest(original_sensor['value_template'])
        with path.open('a') as f:f.write('      json_attributes: '+json.dumps(original_sensor['json_attributes'])+'\n')
        if graphql:
            request=json.dumps({'query':'query Reading { viewer { homes { price } } }'})
            path.write_text(path.read_text().replace('method: GET','method: POST\n  payload: '+json.dumps(request)).replace('  headers:\n','  headers:\n    Content-Type: application/json\n'))
        original=path.read_bytes()
        p=self.rest_proposal(path,[0,'sensor'],[original_sensor,added])
        receipt=prepare(self.root,p,self.target).report()['files'][0]
        self.assertEqual(receipt['policy_status'],REST_GRAPHQL_APPEND_POLICY if graphql else REST_APPEND_POLICY)
        self.backup(p,'1'*64); req={'proposal':p,'kind':'APPLY','checkpoint':'1'*64}
        expected=[['rest:new_reading','absent','r|data.viewer.homes.0.price|multiply|2' if graphql else 'r|temperature|multiply|2']]
        with self.assertRaisesRegex(Exception,'CREATE_REQUIRES_SCOPED_EXTENDED_ADAPTER'):
            self.invoke('plan',req,False)
        self.approved.remove(p['files'][0]['source_id_sha256'])
        with self.assertRaisesRegex(Exception,'SCOPE_OPERATION_NOT_ENROLLED'):
            self.invoke('plan',req)
        self.approved.append(p['files'][0]['source_id_sha256'])
        plan=self.invoke('plan',req)
        self.assertEqual(plan['effects'],expected)
        self.assertNotIn('presence',json.loads(base64.b64decode(plan['wire'])))
        applied=self.apply(req);self.assertEqual(applied['status'],'FILES_VERIFIED');self.assertFalse(applied['ha_activation_verified'])
        self.assertEqual(path.read_bytes().split(b'  sensor:')[0],original.split(b'  sensor:')[0])
        self.assertIn(b'new_reading',path.read_bytes())
        # A proposed DELETE is not a signed inverse of the actual APPLY.
        deletion=self.rest_proposal(path,[0,'sensor'],[original_sensor])
        from hadc_companion.adapter_policy import assess
        with self.assertRaisesRegex(Exception,'SCOPE_REST_REMOVE_REQUIRES_RESTORE'):
            assess(self.root,deletion,self.target,self.approved,allow_extended=True)
        self.backup(deletion,'4'*64)
        with self.assertRaisesRegex(Exception,'SCOPE_REST_REMOVE_REQUIRES_RESTORE'):
            self.invoke('plan',{'proposal':deletion,'kind':'APPLY','checkpoint':'4'*64})
        _,later=self.install('alpha','2'*64);other=self.paths['alpha'].read_bytes()
        self.invoke('recovery-backup',{'request':'3'*64,'parent':applied['revision'],'proposal':p,'password':self.password})
        restore={'proposal':p,'kind':'RESTORE','checkpoint':'3'*64}
        self.assertEqual(self.invoke('plan',restore)['effects'],[[expected[0][0],expected[0][2],expected[0][1]]])
        self.assertEqual(self.apply(restore)['status'],'FILES_VERIFIED')
        self.assertEqual(path.read_bytes(),original);self.assertEqual(self.paths['alpha'].read_bytes(),other)
        self.assertTrue(self.invoke('history',{})['revisions'][0]['head_sources_match'])

    def test_rest_append_admission_boundary(self):
        from hadc_companion.adapter_policy import assess,yaml_node_effects,REST_APPEND_POLICY
        from hadc_companion.file_candidate_review import CandidateError
        sensor={'name':'Reading','unique_id':'external_reading','value_template':'{{ value_json.temperature }}','json_attributes':['temperature']}
        new={'name':'New','unique_id':'new_reading','value_template':'{{ value_json.temperature }}','json_attributes':['temperature']}
        path=self.add_rest(sensor['value_template'])
        with path.open('a') as f:f.write('      json_attributes: [temperature]\n')
        original=path.read_bytes()
        p=self.rest_proposal(path,[0,'sensor'],[sensor,new])
        with self.assertRaisesRegex(CandidateError,'SCOPE_EXTENDED_ADAPTERS_NOT_ENABLED'):
            assess(self.root,p,self.target,self.approved,allow_extended=False)
        report=assess(self.root,p,self.target,self.approved,allow_extended=True)
        self.assertTrue(report['in_local_scope']);self.assertFalse(report['write_authorized'])
        for replacement in ([new,sensor], [{**sensor,'name':'Changed'},new], [sensor,new,{**new,'unique_id':'another'}],
                            [sensor,{**new,'unique_id':'external_reading'}],
                            [sensor,{**new,'value_template':'{{ value_json.humidity }}','json_attributes':['humidity']}],
                            [sensor,{**new,'json_attributes':['temperature','humidity']}],
                            [sensor,{**new,'value_template':'{{ value_json.temperature | int }}'}],
                            [sensor,{**new,'device_class':'temperature'}]):
            with self.subTest(replacement=replacement):
                proposal=self.rest_proposal(path,[0,'sensor'],replacement)
                with self.assertRaises(CandidateError):assess(self.root,proposal,self.target,self.approved,allow_extended=True)
        candidate=prepare(self.root,p,self.target).candidates[0].candidate_bytes
        for before,after in ((original.replace(b'GET',b'POST'),candidate.replace(b'GET',b'POST')),
                             (original.replace(b'https://',b'http://'),candidate.replace(b'https://',b'http://')),
                             (original.replace(b'  method: GET',b'  payload: sample\n  method: GET'),candidate.replace(b'  method: GET',b'  payload: sample\n  method: GET')),
                             (original.replace(b'  method: GET',b'  verify_ssl: false\n  method: GET'),candidate.replace(b'  method: GET',b'  verify_ssl: false\n  method: GET')),
                             (original,candidate.replace(b'example.invalid',b'other.invalid'))):
            with self.assertRaises(CandidateError):yaml_node_effects(before,after,'REST')
        # An unrelated YAML unique_id cannot be mistaken for absent identity.
        (self.root/'other.yaml').write_text('- unique_id: new_reading\n')
        (self.root/'configuration.yaml').write_text((self.root/'configuration.yaml').read_text()+'sensor: !include other.yaml\n')
        p=self.rest_proposal(path,[0,'sensor'],[sensor,new])
        with self.assertRaisesRegex(CandidateError,'SCOPE_RUNTIME_IDENTITY_UNCONFIRMED'):
            assess(self.root,p,self.target,self.approved,allow_extended=True)
        self.assertEqual(path.read_bytes(),original)

    def test_rest_numeric_update_and_selective_restore(self):
        path=self.add_rest();old=path.read_bytes()
        p=self.rest_proposal(path,[0,'sensor',0,'value_template'],'{{ 3 }}')
        self.backup(p,'1'*64); req={'proposal':p,'kind':'APPLY','checkpoint':'1'*64}
        plan=self.invoke('plan',req)
        self.assertEqual(plan['effects'],[['rest:external_reading','n|2','n|3']])
        r=self.apply(req);self.assertEqual(r['status'],'FILES_VERIFIED');self.assertIn(b'{{ 3 }}',path.read_bytes())
        self.assertIn(b'Authorization: !secret rest_credential',path.read_bytes());self.assertIn(b'https://example.invalid/data',path.read_bytes())
        self.assertEqual(self.invoke('history',{})['revisions'][0]['revision'],r['revision'])
        self.invoke('recovery-backup',{'request':'2'*64,'parent':r['revision'],'proposal':p,'password':self.password})
        restore={'proposal':p,'kind':'RESTORE','checkpoint':'2'*64}
        self.assertEqual(self.invoke('plan',restore)['effects'],[['rest:external_reading','n|3','n|2']])
        self.assertEqual(self.apply(restore)['status'],'FILES_VERIFIED');self.assertEqual(path.read_bytes(),old)

    def test_rest_response_witness_signed_apply_and_selective_restore(self):
        expression="{{ value_json.temperature }}"
        path=self.add_rest(expression)
        with path.open('a') as f:f.write('      json_attributes: [temperature, humidity]\n')
        original=path.read_bytes()
        p=self.rest_proposal(path,[0,'sensor',0,'value_template'],"{{ value_json['temperature'] | float(0) * 2 }}")
        self.backup(p,'1'*64); req={'proposal':p,'kind':'APPLY','checkpoint':'1'*64}
        expected=[['rest:external_reading','r|temperature|identity|0','r|temperature|multiply|2']]
        plan=self.invoke('plan',req)
        self.assertEqual(plan['effects'],expected)
        applied=self.apply(req)
        self.assertEqual(applied['status'],'FILES_VERIFIED');self.assertFalse(applied['ha_activation_verified'])
        self.assertIn(b'json_attributes: [temperature, humidity]',path.read_bytes())
        self.assertIn(b'Authorization: !secret rest_credential',path.read_bytes())
        _,later=self.install('alpha','2'*64);other=self.paths['alpha'].read_bytes()
        self.invoke('recovery-backup',{'request':'3'*64,'parent':applied['revision'],'proposal':p,'password':self.password})
        restore={'proposal':p,'kind':'RESTORE','checkpoint':'3'*64}
        self.assertEqual(self.invoke('plan',restore)['effects'],[[expected[0][0],expected[0][2],expected[0][1]]])
        self.assertEqual(self.apply(restore)['status'],'FILES_VERIFIED')
        self.assertEqual(path.read_bytes(),original);self.assertEqual(self.paths['alpha'].read_bytes(),other)
        self.assertEqual(self.paths['beta'].read_bytes(),self.originals['beta'])

    def test_nested_rest_witness_signed_apply_and_selective_restore(self):
        expression="{{ value_json.data.viewer.homes[0].currentSubscription.priceInfo.current.total }}"
        path=self.add_rest(expression)
        with path.open('a') as f:f.write('      json_attributes: [data, humidity]\n')
        original=path.read_bytes()
        p=self.rest_proposal(path,[0,'sensor',0,'value_template'],"{{ value_json['data'].viewer.homes[0].currentSubscription['priceInfo'].current.total | float(0) * 2 }}")
        self.backup(p,'1'*64); req={'proposal':p,'kind':'APPLY','checkpoint':'1'*64}
        expected=[['rest:external_reading','r|data.viewer.homes.0.currentSubscription.priceInfo.current.total|identity|0','r|data.viewer.homes.0.currentSubscription.priceInfo.current.total|multiply|2']]
        plan=self.invoke('plan',req)
        self.assertEqual(plan['effects'],expected)
        applied=self.apply(req)
        self.assertEqual(applied['status'],'FILES_VERIFIED');self.assertFalse(applied['ha_activation_verified'])
        self.assertIn(b'json_attributes: [data, humidity]',path.read_bytes())
        self.assertIn(b'Authorization: !secret rest_credential',path.read_bytes())
        _,later=self.install('alpha','2'*64);other=self.paths['alpha'].read_bytes()
        self.invoke('recovery-backup',{'request':'3'*64,'parent':applied['revision'],'proposal':p,'password':self.password})
        restore={'proposal':p,'kind':'RESTORE','checkpoint':'3'*64}
        self.assertEqual(self.invoke('plan',restore)['effects'],[[expected[0][0],expected[0][2],expected[0][1]]])
        self.assertEqual(self.apply(restore)['status'],'FILES_VERIFIED')
        self.assertEqual(path.read_bytes(),original);self.assertEqual(self.paths['alpha'].read_bytes(),other)
        self.assertEqual(self.paths['beta'].read_bytes(),self.originals['beta'])

    def test_rest_response_witness_policy_boundary(self):
        from hadc_companion.adapter_policy import yaml_node_effects,effect_dependencies
        path=self.add_rest("{{ value_json['temperature'] | float(0) }}")
        with path.open('a') as f:f.write('      json_attributes: [temperature, humidity]\n')
        old=path.read_bytes();new=old.replace(b'float(0)',b'float(0) - 0.25')
        effect=[['rest:external_reading','r|temperature|identity|0','r|temperature|subtract|0.25']]
        self.assertEqual(yaml_node_effects(old,new,'REST'),effect)
        self.assertEqual(yaml_node_effects(new,old,'REST'),[[effect[0][0],effect[0][2],effect[0][1]]])
        self.assertEqual(effect_dependencies(effect),set())
        # Ordinary dotted or quoted root access is allowed, but a change of
        # syntax alone is not a distinguishing runtime effect.
        for form in ("{{ value_json.temperature }}",'{{ value_json["temperature"] }}',"{{ value_json['temperature'] }}"):
            alternate=old.replace(json.dumps("{{ value_json['temperature'] | float(0) }}").encode(),json.dumps(form).encode())
            self.assertEqual(yaml_node_effects(alternate,new,'REST'),effect)
            with self.assertRaises(CandidateError):yaml_node_effects(alternate,old,'REST')
        for candidate in (old.replace(b'float(0)',b'float(0) + 0'),old.replace(b'float(0)',b'float(0) * 1'),
                          new.replace(b"['temperature']",b"['humidity']"),new.replace(b'float(0)',b'int(0)'),
                          new.replace(b'float(0)',b'float(0) * 2 + 1'),new.replace(b'float(0)',b'float(0) / 2'),
                          new.replace(b"['temperature']",b"['temperature']['value']"),
                          new.replace(b'json_attributes: [temperature, humidity]',b'json_attributes: [temperature]'),
                          new.replace(b'method: GET',b'method: POST'),new.replace(b'rest_credential',b'other_credential'),
                          new.replace(b'example.invalid/data',b'example.invalid/else'),
                          new.replace(b'scan_interval: 30',b'scan_interval: 5'),
                          new.replace(b'method: GET',b'method: GET\n  payload: read'),
                          new.replace(b'external_reading',b'other_reading')):
            with self.subTest(candidate=candidate),self.assertRaises(CandidateError):yaml_node_effects(old,candidate,'REST')
        for before in (old.replace(b'      json_attributes: [temperature, humidity]\n',b''),
                       old.replace(b'[temperature, humidity]',b'[humidity]'),old.replace(b'[temperature, humidity]',b'[temperature, temperature]'),
                       old.replace(b'[temperature, humidity]',b'temperature'),
                       old.replace(b'[temperature, humidity]',b'[temperature, !secret hidden]'),
                       old+b'      json_attributes_path: $.nested\n',
                       old.replace(b'  method: GET',b'  json_attributes_path: $.nested\n  method: GET'),
                       old.replace(b'temperature',b'friendly_name'),old.replace(b'temperature',b'token'),old.replace(b'temperature',b'items')):
            with self.subTest(before=before),self.assertRaises(CandidateError):
                yaml_node_effects(before,before.replace(b'float(0)',b'float(0) * 2'),'REST')
        with self.assertRaises(CandidateError):yaml_node_effects(old.replace(b'value_template:',b'state:'),new.replace(b'value_template:',b'state:'),'TEMPLATE')
        self.assertEqual(path.read_bytes(),old)

    def test_nested_rest_witness_policy_boundary(self):
        from hadc_companion.adapter_policy import yaml_node_effects,effect_dependencies
        path=self.add_rest("{{ value_json.data.home.price }}")
        with path.open('a') as f:f.write('      json_attributes: [data, humidity]\n')
        old=path.read_bytes()
        new=old.replace(b'value_json.data.home.price',b"value_json['data'].home['price'] | float(0) + 1")
        expected=[['rest:external_reading','r|data.home.price|identity|0','r|data.home.price|add|1']]
        self.assertEqual(yaml_node_effects(old,new,'REST'),expected)
        self.assertEqual(effect_dependencies(expected),set())
        self.assertEqual(yaml_node_effects(new,old,'REST'),[[expected[0][0],expected[0][2],expected[0][1]]])
        for access in (b'data.home.price.other',b'data.home.other',b'humidity.home.price',b'data.home.price[0]',
                       b'data.home.price.other.too_deep',b'data.home.price()',b'data.home[price]',b'data.home.price | int(0)',
                       b'data.home.price | float(0) + 0'):
            candidate=old.replace(b'data.home.price',access)
            with self.subTest(access=access),self.assertRaises(CandidateError):yaml_node_effects(old,candidate,'REST')
        for access in (b'data.token.price',b'data.items.price',b'data.home.__class__',b'data.a.b.c.d.e.f.g.h',b'data[16].price',b'data[-1].price',b'data[01].price',b'data.0.price',b'data[\"0\"].price',b'data.Token.price'):
            before=old.replace(b'data.home.price',access)
            after=before.replace(b' }}',b' | float(0) + 1 }}')
            with self.subTest(access=access),self.assertRaises(CandidateError):yaml_node_effects(before,after,'REST')
        array_before=old.replace(b'data.home.price',b'data.viewer.homes[15].currentSubscription.priceInfo.current.total')
        array_after=array_before.replace(b' }}',b' | float(0) + 1 }}')
        self.assertEqual(yaml_node_effects(array_before,array_after,'REST'),
            [['rest:external_reading','r|data.viewer.homes.15.currentSubscription.priceInfo.current.total|identity|0',
              'r|data.viewer.homes.15.currentSubscription.priceInfo.current.total|add|1']])
        for invalid in (old.replace(b'[data, humidity]',b'[humidity]'),old.replace(b'[data, humidity]',b'[data, data]'),
                        old+b'      json_attributes_path: $.nested\n'):
            with self.assertRaises(CandidateError):yaml_node_effects(invalid,invalid.replace(b' }}',b' | float(0) + 1 }}'),'REST')
        self.assertEqual(path.read_bytes(),old)

    def test_rest_metadata_can_preserve_dynamic_payload(self):
        path=self.add_rest('{{ value_json.temperature }}')
        p=self.rest_proposal(path,[0,'sensor',0],{'name':'Reading','unique_id':'external_reading','value_template':'{{ value_json.temperature }}','unit_of_measurement':'C'})
        self.backup(p,'1'*64);req={'proposal':p,'kind':'APPLY','checkpoint':'1'*64}
        self.assertEqual(self.invoke('plan',req)['effects'],[['rest:external_reading','available','available',{'unit_of_measurement':None},{'unit_of_measurement':'C'}]])
        self.assertEqual(self.apply(req)['status'],'FILES_VERIFIED')
        self.assertIn(b'value_json.temperature',path.read_bytes());self.assertTrue(self.invoke('history',{})['revisions'][0]['head_sources_match'])

    def test_rest_endpoint_and_polling_change_denied(self):
        from hadc_companion.adapter_policy import yaml_node_effects
        path=self.add_rest();old=path.read_bytes()
        for new in (old.replace(b'example.invalid/data',b'example.invalid/other'),old.replace(b'scan_interval: 30',b'scan_interval: 5'),
                    old.replace(b'method: GET',b'method: POST'),old.replace(b'rest_credential',b'other_credential'),old.replace(b'external_reading',b'new_reading')):
            with self.subTest(new=new),self.assertRaises(CandidateError):yaml_node_effects(old,new,'REST')
        self.assertEqual(path.read_bytes(),old)

    def test_rest_duplicate_in_legacy_sensor_block_rejected(self):
        path=self.add_rest();old=path.read_bytes()
        with (self.root/'configuration.yaml').open('a') as f:f.write('sensor:\n  - platform: rest\n    unique_id: external_reading\n    resource: https://example.invalid/other\n')
        p=self.rest_proposal(path,[0,'sensor',0,'value_template'],'{{ 3 }}');self.backup(p,'1'*64)
        with self.assertRaisesRegex(CandidateError,'SCOPE_RUNTIME_IDENTITY_UNCONFIRMED'):
            self.invoke('plan',{'proposal':p,'kind':'APPLY','checkpoint':'1'*64})
        self.assertEqual(path.read_bytes(),old)

    def test_pyscript_update_and_selective_restore_with_later_independent_group(self):
        path=self.add_pyscript();old=path.read_bytes()
        p=self.pyscript_proposal(path,'state.set("pyscript.status_demo_value", 7)\n')
        self.backup(p,'1'*64);req={'proposal':p,'kind':'APPLY','checkpoint':'1'*64}
        self.assertEqual(self.invoke('plan',req)['effects'],[['pyscript:status_demo:pyscript.status_demo_value','n|2','n|7']])
        a=self.apply(req);self.assertEqual(a['status'],'FILES_VERIFIED');self.assertFalse(a['ha_activation_verified'])
        _,b=self.install('alpha','2'*64);self.assertNotEqual(a['source_scope'],b['source_scope'])
        later=self.paths['alpha'].read_bytes();self.invoke('recovery-backup',{'request':'3'*64,'parent':a['revision'],'proposal':p,'password':self.password})
        self.assertEqual(self.apply({'proposal':p,'kind':'RESTORE','checkpoint':'3'*64})['status'],'FILES_VERIFIED')
        self.assertEqual(path.read_bytes(),old);self.assertEqual(self.paths['alpha'].read_bytes(),later)
        self.assertEqual(len(self.invoke('history',{})['revisions']),3)

    def test_pyscript_policy_rejects_non_declarative_code_and_changed_identity(self):
        from hadc_companion.adapter_policy import pyscript_effects
        path=self.add_pyscript();old=path.read_bytes();relative='pyscript/status_demo.py'
        cases=['import math\nstate.set("pyscript.status_demo_value", 3)',
               'state.set("light.example", 3)', 'state.set("pyscript.other", 3)',
               'state.set("pyscript.status_demo_other", 3)', 'state.set("pyscript.status_demo_value", 3)\nlight.turn_on(entity_id="light.example")',
               'state.set("pyscript.status_demo_value", state.get("sensor.x"))',
               'state.set("pyscript.status_demo_value", float(state.get("sensor.x")))',
               '@time_trigger("startup")\ndef f():\n    state.set("pyscript.status_demo_value", 3)',
               'state.set("pyscript.status_demo_value", 3, x=1)',
               'state.set("pyscript.status_demo_value", "unknown")',
               'state.set("pyscript.status_demo_value", 3)\nstate.set("pyscript.status_demo_value", 4)']
        for candidate in cases:
            with self.subTest(candidate=candidate),self.assertRaises(CandidateError):pyscript_effects(relative,old,candidate.encode())
        with self.assertRaises(CandidateError):pyscript_effects('pyscript/apps/status_demo.py',old,b'state.set("pyscript.status_demo_value", 3)')
        self.assertEqual(path.read_bytes(),old)

    def test_pyscript_text_and_numeric_dependency_effects(self):
        from hadc_companion.adapter_policy import pyscript_effects
        old=b'state.set("pyscript.status_demo_value", float(state.get("sensor.x")) * 2)\nstate.set("pyscript.status_demo_text", "Ready")\n'
        new=old.replace(b'* 2',b'* 3').replace(b'Ready',b'Running')
        self.assertEqual(pyscript_effects('pyscript/status_demo.py',old,new),[
            ['pyscript:status_demo:pyscript.status_demo_text','t|Ready','t|Running'],
            ['pyscript:status_demo:pyscript.status_demo_value','s|sensor.x|multiply|2','s|sensor.x|multiply|3']])

    def test_triggered_pyscript_signed_apply_and_restore(self):
        old='@time_trigger("startup")\n@state_trigger("sensor.x")\ndef update_value():\n    state.set("pyscript.status_demo_value", float(state.get("sensor.x")) * 2)\n'
        # Broker validates signed file scope and effect expressions, not actual HA execution.
        path=self.add_pyscript(old); new=old.replace('* 2','* 3')
        p=self.pyscript_proposal(path,new)
        self.backup(p,'1'*64); req={'proposal':p,'kind':'APPLY','checkpoint':'1'*64}
        self.assertEqual(self.invoke('plan',req)['effects'],[['pyscript:status_demo:pyscript.status_demo_value','s|sensor.x|multiply|2','s|sensor.x|multiply|3']])
        a=self.apply(req);self.assertEqual(a['status'],'FILES_VERIFIED');self.assertFalse(a['ha_activation_verified'])
        self.assertEqual(path.read_text(),new)
        self.invoke('recovery-backup',{'request':'2'*64,'parent':a['revision'],'proposal':p,'password':self.password})
        self.assertEqual(self.apply({'proposal':p,'kind':'RESTORE','checkpoint':'2'*64})['status'],'FILES_VERIFIED')
        self.assertEqual(path.read_text(),old)

    def test_triggered_pyscript_contract_rejects_changed_or_executable_entrypoints(self):
        from hadc_companion.adapter_policy import pyscript_effects
        path='pyscript/status_demo.py'
        old='@time_trigger("startup")\n@state_trigger("sensor.x")\ndef update_value():\n    state.set("pyscript.status_demo_value", float(state.get("sensor.x")) * 2)\n'
        new=old.replace('* 2','* 3')
        cases=[new.replace('"startup"','"period(now, 1s)"'),new.replace('@time_trigger("startup")\n',''),
               new.replace('@state_trigger("sensor.x")\n',''),new.replace('sensor.x','sensor.y'),
               new.replace('state_trigger("sensor.x")','state_trigger("sensor.x > 0")'),
               new.replace('state_trigger("sensor.x")','state_trigger("sensor.x", "sensor.y")'),
               new.replace('state_trigger("sensor.x")','state_trigger("sensor.x", state_check_now=True)'),
               new.replace('update_value','another_value'),new.replace('update_value()','update_value(arg=state.get("sensor.x"))'),
               new.replace('update_value()','update_value() -> state.get("sensor.x")'),
               new+'    light.turn_on(entity_id="light.example")\n',new+'update_value()\n',
               '@service\n'+new,new.replace('def update_value','async def update_value'),
               new.replace('def update_value','def state'),new.replace('def update_value','def float'),
               new.replace('float(state.get("sensor.x"))','float(state.get("sensor.y"))'),
               new.replace('pyscript.status_demo_value','pyscript.status_demo_other')]
        for candidate in cases:
            with self.subTest(candidate=candidate),self.assertRaises(CandidateError):pyscript_effects(path,old.encode(),candidate.encode())
        # A startup-only function can be revised, but cannot gain a state trigger.
        start=old.replace('@state_trigger("sensor.x")\n','')
        self.assertEqual(pyscript_effects(path,start.encode(),start.replace('* 2','* 3').encode())[0][2],'s|sensor.x|multiply|3')
        with self.assertRaises(CandidateError):pyscript_effects(path,start.encode(),new.encode())

    def text_proposal(self,old,new):
        path=self.paths['alpha']
        path.write_text("- sensor:\n  - name: Status\n    unique_id: alpha_measurement\n    state: "+json.dumps(old,ensure_ascii=False)+"\n")
        original=path.read_bytes()
        p=self.proposal(['alpha'])
        p['files'][0]['edits'][0].update(old_scalar_sha256=digest(old.encode()),new_template=new)
        return p,original

    def test_template_text_dependency_signed_apply_restore(self):
        old="{{ 'Status: ' ~ states('input_text.demo') }}"
        new="{{ 'Läge: ' ~ states('input_text.demo') ~ ' idag' }}"
        p,original=self.text_proposal(old,new)
        self.backup(p,'1'*64); req={'proposal':p,'kind':'APPLY','checkpoint':'1'*64}
        self.assertEqual(self.invoke('plan',req)['effects'],[
            ['alpha_measurement','u|input_text.demo|Status: |','u|input_text.demo|Läge: | idag']])
        a=self.apply(req);self.assertEqual(a['status'],'FILES_VERIFIED')
        self.invoke('recovery-backup',{'request':'2'*64,'parent':a['revision'],'proposal':p,'password':self.password})
        self.assertEqual(self.apply({'proposal':p,'kind':'RESTORE','checkpoint':'2'*64})['status'],'FILES_VERIFIED')
        self.assertEqual(self.paths['alpha'].read_bytes(),original)

    def test_template_literal_text_signed_apply(self):
        p,original=self.text_proposal("{{ 'Klar' }}","{{ 'Pågår' }}")
        self.backup(p,'1'*64);req={'proposal':p,'kind':'APPLY','checkpoint':'1'*64}
        self.assertEqual(self.invoke('plan',req)['effects'],[['alpha_measurement','t|Klar','t|Pågår']])
        self.assertEqual(self.apply(req)['status'],'FILES_VERIFIED')

    def test_template_text_refuses_changed_type_dependency_and_metadata(self):
        from hadc_companion.adapter_policy import yaml_node_effects,expression
        def source(expr,extra=''):
            return ('- sensor:\n  - unique_id: demo\n    state: '+json.dumps(expr,ensure_ascii=False)+'\n'+extra).encode()
        old="{{ 'Status: ' ~ states('input_text.demo') }}"
        new="{{ 'Läge: ' ~ states('input_text.demo') }}"
        for candidate in ("{{ 2 }}","{{ 'Klar' }}",new.replace('input_text.demo','input_text.other'),"{{ states('input_text.demo') | upper }}","{{ 'password: ' ~ states('input_text.demo') }}"):
            with self.subTest(candidate=candidate),self.assertRaises(CandidateError):yaml_node_effects(source(old),source(candidate),'TEMPLATE')
        for field in ('device_class','state_class','unit_of_measurement'):
            extra='    '+field+': value\n'
            with self.subTest(field=field),self.assertRaisesRegex(CandidateError,'SCOPE_TEXT_SENSOR_METADATA_UNQUALIFIED'):
                yaml_node_effects(source(old,extra),source(new,extra),'TEMPLATE')
        for text in ('unknown','unavailable','true','123','password'):
            with self.subTest(text=text),self.assertRaises(CandidateError):expression("{{ '"+text+"' }}",allow_text=True)
        with self.assertRaises(CandidateError):expression(new)

    def test_multiple_publishers_with_local_values_signed_apply_restore(self):
        old='@time_trigger("startup")\n@state_trigger("sensor.x")\ndef numeric_value():\n    value = float(state.get("sensor.x")) * 2\n    state.set("pyscript.status_demo_value", value)\n\n@time_trigger("startup")\ndef label_value():\n    label = "Ready"\n    state.set("pyscript.status_demo_label", label)\n'
        path=self.add_pyscript(old); new=old.replace('* 2','* 3').replace('"Ready"','"Running"')
        p=self.pyscript_proposal(path,new)
        self.backup(p,'1'*64); req={'proposal':p,'kind':'APPLY','checkpoint':'1'*64}
        self.assertEqual(self.invoke('plan',req)['effects'],[
            ['pyscript:status_demo:pyscript.status_demo_label','t|Ready','t|Running'],
            ['pyscript:status_demo:pyscript.status_demo_value','s|sensor.x|multiply|2','s|sensor.x|multiply|3']])
        a=self.apply(req);self.assertEqual(a['status'],'FILES_VERIFIED');self.assertEqual(path.read_text(),new)
        self.assertFalse(a['ha_activation_verified'])
        self.invoke('recovery-backup',{'request':'2'*64,'parent':a['revision'],'proposal':p,'password':self.password})
        self.assertEqual(self.apply({'proposal':p,'kind':'RESTORE','checkpoint':'2'*64})['status'],'FILES_VERIFIED')
        self.assertEqual(path.read_text(),old)
        self.assertEqual(len(self.invoke('history',{})['revisions']),2)

    def test_multiple_publishers_reject_unsafe_locals_and_trigger_changes(self):
        from hadc_companion.adapter_policy import pyscript_effects
        path='pyscript/status_demo.py'
        old='@time_trigger("startup")\n@state_trigger("sensor.x")\ndef numeric_value():\n    value = float(state.get("sensor.x")) * 2\n    state.set("pyscript.status_demo_value", value)\n\n@time_trigger("startup")\ndef label_value():\n    label = "Ready"\n    state.set("pyscript.status_demo_label", label)\n'
        new=old.replace('* 2','* 3')
        cases=[new.replace('value = float','state = float'),
               new.replace('value = float','float = float'),
               new.replace('value = float','numeric_value = float'),
               new.replace('    state.set("pyscript.status_demo_value", value)','    value = 5\n    state.set("pyscript.status_demo_value", value)'),
               new.replace('    value = float','    ignored = 42\n    value = float'),
               new.replace('    label = "Ready"','    label = task.sleep(1)'),
               new.replace('    label = "Ready"','    label = value'),
               new.replace('    label = "Ready"','    label = state.get("sensor.x")'),
               new.replace('    label = "Ready"','    label = "Ready"\n    light.turn_on(entity_id="light.demo")'),
               new.replace('status_demo_label','status_demo_value'),
               new.replace('def label_value','def numeric_value'),
               new.replace('def label_value','def other_value'),
               new.replace('sensor.x','sensor.y'),
               new.replace('@time_trigger("startup")\ndef label_value','@time_trigger("period(now, 1s)")\ndef label_value'),
               new+'\nstate.set("pyscript.status_demo_extra", 3)\n']
        for candidate in cases:
            with self.subTest(candidate=candidate),self.assertRaises(CandidateError):pyscript_effects(path,old.encode(),candidate.encode())
        # Same effect wire as the previous direct-publication adapter.
        inline=old.replace('    value = float(state.get("sensor.x")) * 2\n    state.set("pyscript.status_demo_value", value)','    state.set("pyscript.status_demo_value", float(state.get("sensor.x")) * 2)')
        self.assertEqual(pyscript_effects(path,inline.encode(),new.encode()),pyscript_effects(path,old.encode(),new.encode()))

    def test_pure_helpers_and_binary_template_signed_mixed_apply_restore(self):
        # Real signed broker, real files and SQLite; Supervisor/archive are fixtures.
        old_template="{{ 'Open' if is_state('binary_sensor.example', 'on') else 'Closed' }}"
        new_template="{{ 'Active' if is_state('binary_sensor.example', 'on') else 'Idle' }}"
        self.paths['alpha'].write_text("- sensor:\n  - name: Example\n    unique_id: alpha_measurement\n    state: "+json.dumps(old_template)+"\n")
        template_before=self.paths['alpha'].read_bytes()
        old_script='''def scale(reading, factor):
    scaled = reading * factor
    return scaled

def calculate(factor):
    reading = float(state.get("sensor.example"))
    return scale(reading, factor)

def label(yes, no):
    return yes if state.get("binary_sensor.example") == "on" else no

@time_trigger("startup")
@state_trigger("sensor.example", "binary_sensor.example")
def publish_values():
    value = calculate(2)
    alias = value
    state.set("pyscript.status_demo_value", alias)
    state.set("pyscript.status_demo_label", label("Open", "Closed"))
'''
        new_script=old_script.replace('calculate(2)','calculate(3)').replace('label("Open", "Closed")','label("Active", "Idle")')
        script=self.add_pyscript(old_script)
        p=self.proposal(['alpha']);p['files'][0]['edits'][0]['old_scalar_sha256']=digest(old_template.encode())
        p['files'][0]['edits'][0]['new_template']=new_template
        p['files']+=self.pyscript_proposal(script,new_script)['files']
        self.backup(p,'1'*64); req={'proposal':p,'kind':'APPLY','checkpoint':'1'*64}
        effects=[['alpha_measurement','bt|binary_sensor.example|Open|Closed','bt|binary_sensor.example|Active|Idle'],
                 ['pyscript:status_demo:pyscript.status_demo_label','bt|binary_sensor.example|Open|Closed','bt|binary_sensor.example|Active|Idle'],
                 ['pyscript:status_demo:pyscript.status_demo_value','s|sensor.example|multiply|2','s|sensor.example|multiply|3']]
        self.assertEqual(self.invoke('plan',req)['effects'],effects)
        result=self.apply(req);self.assertEqual(result['status'],'FILES_VERIFIED');self.assertFalse(result['ha_activation_verified'])
        self.assertIn(b'Active',self.paths['alpha'].read_bytes());self.assertEqual(script.read_text(),new_script)
        self.approved.append(self.ids['beta']);self.install('beta','2'*64);later=self.paths['beta'].read_bytes()
        self.invoke('recovery-backup',{'request':'3'*64,'parent':result['revision'],'proposal':p,'password':self.password})
        restore={'proposal':p,'kind':'RESTORE','checkpoint':'3'*64}
        self.assertEqual(self.invoke('plan',restore)['effects'],[[name,after,before] for name,before,after in effects])
        self.assertEqual(self.apply(restore)['status'],'FILES_VERIFIED')
        self.assertEqual(self.paths['alpha'].read_bytes(),template_before);self.assertEqual(script.read_text(),old_script)
        self.assertEqual(self.paths['beta'].read_bytes(),later)

    def test_pure_helper_and_conditional_policy_rejects_unsafe_paths(self):
        from hadc_companion.adapter_policy import pyscript_effects,expression,effect_dependencies
        path='pyscript/status_demo.py'
        old='''def scale(value, factor):
    return value * factor

@time_trigger("startup")
@state_trigger("sensor.example", "binary_sensor.example")
def publish_values():
    state.set("pyscript.status_demo_value", scale(float(state.get("sensor.example")), 2))
    state.set("pyscript.status_demo_label", "Open" if state.get("binary_sensor.example") == "on" else "Closed")
'''
        new=old.replace(')), 2)', ')), 3)').replace('"Open"','"Active"')
        effects=pyscript_effects(path,old.encode(),new.encode())
        self.assertEqual(effect_dependencies(effects),{'sensor.example','binary_sensor.example'})
        self.assertEqual(expression("{{ 3 if is_state('input_boolean.example', 'off') else 4 }}",True),('bn|input_boolean.example|4|3','input_boolean.example'))
        cases=[new.replace('return value * factor','return scale(value, factor)'),
               new.replace('return value * factor','return value'),
               new.replace('return value * factor','return value * factor + 2'),
               new.replace('return value * factor','light.turn_on(entity_id="light.example")\n    return value * factor'),
               new.replace('def scale(value, factor)','def scale(value, factor=3)'),
               new.replace('def scale(value, factor)','def scale(value: int, factor)'),
               new.replace('def scale(value, factor)','def scale(state, factor)'),
               'def unused():\n    return 3\n\n'+new,
               new.replace('return value * factor','return later(value, factor)').replace('@time_trigger','def later(value, factor):\n    return value * factor\n\n@time_trigger'),
               new.replace('"binary_sensor.example")','"binary_sensor.other")'),
               new.replace('== "on"','!= "on"'),
               new.replace('else "Closed"','else task.sleep(1)'),
               new.replace('else "Closed"','else 3'),
               new.replace('else "Closed"','else "Active"'),
               new.replace('"sensor.example", "binary_sensor.example"','"sensor.example"'),
               new.replace('"Active" if state.get("binary_sensor.example") == "on" else "Closed"','"Active"')]
        for candidate in cases:
            with self.subTest(candidate=candidate),self.assertRaises(CandidateError):pyscript_effects(path,old.encode(),candidate.encode())
        for value in ("{{ 1 if is_state('input_boolean.example', 'on') else 1.0 }}",
                      "{{ 1 if is_state('sensor.example', 'on') else 2 }}",
                      "{{ 'unknown' if is_state('input_boolean.example', 'on') else 'Closed' }}",
                      "{{ 1 if is_state('input_boolean.example', 'on') else states('sensor.example') }}"):
            with self.subTest(value=value),self.assertRaises(CandidateError):expression(value,True)
        with self.assertRaises(CandidateError):expression("{{ 1 if is_state('input_boolean.example', 'on') else 2 }}")

    def test_structured_binary_pyscript_signed_apply_restore(self):
        # Ordinary broker and signature path, real files; Supervisor/archive doubles.
        from hadc_companion.adapter_policy import pyscript_effects
        old='''def choose(first, second):
    if state.get("input_boolean.example") == "on":
        result = first + 1
        return result
    return second

@time_trigger("startup")
@state_trigger("input_boolean.example", "binary_sensor.example")
def publish_values():
    state.set("pyscript.status_demo_level", choose(2, 1))
    if state.get("binary_sensor.example") == "off":
        label = "Closed"
        state.set("pyscript.status_demo_label", label)
        state.set("pyscript.status_demo_count", 3)
    else:
        label = "Open"
        state.set("pyscript.status_demo_label", label)
        state.set("pyscript.status_demo_count", 4)
'''
        new=old.replace('choose(2, 1)','choose(4, 2)').replace('"Closed"','"Idle"').replace('"Open"','"Active"').replace('count", 3','count", 5').replace('count", 4','count", 6')
        script=self.add_pyscript(old)
        p=self.pyscript_proposal(script,new)
        expected=[['pyscript:status_demo:pyscript.status_demo_count','bn|binary_sensor.example|4|3','bn|binary_sensor.example|6|5'],
                  ['pyscript:status_demo:pyscript.status_demo_label','bt|binary_sensor.example|Open|Closed','bt|binary_sensor.example|Active|Idle'],
                  ['pyscript:status_demo:pyscript.status_demo_level','bn|input_boolean.example|3|1','bn|input_boolean.example|5|2']]
        self.assertEqual(pyscript_effects('pyscript/status_demo.py',old.encode(),new.encode()),expected)
        self.backup(p,'1'*64); req={'proposal':p,'kind':'APPLY','checkpoint':'1'*64}
        self.assertEqual(self.invoke('plan',req)['effects'],expected)
        result=self.apply(req);self.assertEqual(result['status'],'FILES_VERIFIED');self.assertFalse(result['ha_activation_verified'])
        self.assertEqual(script.read_text(),new)
        self.approved.append(self.ids['beta']);self.install('beta','2'*64);later=self.paths['beta'].read_bytes()
        self.invoke('recovery-backup',{'request':'3'*64,'parent':result['revision'],'proposal':p,'password':self.password})
        restore={'proposal':p,'kind':'RESTORE','checkpoint':'3'*64}
        self.assertEqual(self.invoke('plan',restore)['effects'],[[name,after,before] for name,before,after in expected])
        self.assertEqual(self.apply(restore)['status'],'FILES_VERIFIED')
        self.assertEqual(script.read_text(),old);self.assertEqual(self.paths['beta'].read_bytes(),later)

    def test_structured_binary_pyscript_rejects_non_equivalent_paths(self):
        from hadc_companion.adapter_policy import pyscript_effects, pyscript_outputs
        path='pyscript/status_demo.py'
        old='''def choose(first, second):
    if state.get("input_boolean.example") == "on":
        return first
    else:
        return second

@time_trigger("startup")
@state_trigger("input_boolean.example", "binary_sensor.example")
def publish_values():
    state.set("pyscript.status_demo_level", choose(2, 1))
    if state.get("binary_sensor.example") == "on":
        state.set("pyscript.status_demo_label", "Open")
        state.set("pyscript.status_demo_count", 4)
    else:
        state.set("pyscript.status_demo_label", "Closed")
        state.set("pyscript.status_demo_count", 3)
'''
        new=old.replace('choose(2, 1)','choose(4, 1)').replace('"Open"','"Active"')
        effects=pyscript_effects(path,old.encode(),new.encode())
        # Explicit and implicit terminal returns have identical observable contracts.
        implicit=new.replace('    else:\n        return second','    return second')
        self.assertEqual(pyscript_effects(path,old.encode(),implicit.encode()),effects)
        inline=new.replace('    if state.get("input_boolean.example") == "on":\n        return first\n    else:\n        return second','    return first if state.get("input_boolean.example") == "on" else second')
        self.assertEqual(pyscript_effects(path,old.encode(),inline.encode()),effects)
        cases=[new.replace('        return first','        light.turn_on(entity_id="light.example")\n        return first'),
               new.replace('        return second','        return task.sleep(1)'),
               new.replace('        return second','        return first'),
               new.replace('        return first','        first = 5\n        return first'),
               new.replace('        return first','        unused = 5\n        return first'),
               new.replace('        return first','        if state.get("input_boolean.example") == "on":\n            return first'),
               new.replace('    else:\n        return second','    return second\n    return first'),
               new.replace('        state.set("pyscript.status_demo_count", 3)','        state.set("pyscript.status_demo_other", 3)'),
               new.replace('        state.set("pyscript.status_demo_label", "Closed")\n        state.set("pyscript.status_demo_count", 3)','        state.set("pyscript.status_demo_count", 3)\n        state.set("pyscript.status_demo_label", "Closed")'),
               new.replace('        state.set("pyscript.status_demo_count", 3)','        state.set("pyscript.status_demo_label", "Other")'),
               new.replace('        state.set("pyscript.status_demo_label", "Closed")','        light.turn_on(entity_id="light.example")\n        state.set("pyscript.status_demo_label", "Closed")'),
               new.replace('        state.set("pyscript.status_demo_label", "Closed")','        state.set("pyscript.status_demo_label", "UNKNOWN")'),
               new.replace('        state.set("pyscript.status_demo_label", "Closed")','        state.set("pyscript.status_demo_label", "123")'),
               new.replace('        state.set("pyscript.status_demo_label", "Closed")','        state.set("pyscript.status_demo_label", "Active")'),
               new.replace('        state.set("pyscript.status_demo_count", 3)','        state.set("pyscript.status_demo_count", float(state.get("sensor.example")))'),
               new+'    state.set("pyscript.status_demo_extra", 3)\n',
               new.replace('    else:\n        state.set("pyscript.status_demo_label", "Closed")\n        state.set("pyscript.status_demo_count", 3)\n',''),
               new.replace('"input_boolean.example", "binary_sensor.example"','"input_boolean.example"')]
        for candidate in cases:
            with self.subTest(candidate=candidate),self.assertRaises(CandidateError):pyscript_outputs(path,candidate.encode())
        # A new valid module contract cannot replace the original dependency.
        changed=new.replace('input_boolean.example','input_boolean.other')
        with self.assertRaises(CandidateError):pyscript_effects(path,old.encode(),changed.encode())

    def test_literal_table_pyscript_signed_apply_restore(self):
        from hadc_companion.adapter_policy import pyscript_effects,effect_dependencies
        old='''def scale(reading, factor):
    return reading * factor

@time_trigger("startup")
@state_trigger("sensor.example", "input_number.example")
def publish_values():
    for target, source, factor in (
        ("pyscript.status_demo_first", "sensor.example", 2),
        ("pyscript.status_demo_second", "input_number.example", -3),
    ):
        state.set(target, scale(float(state.get(source)), factor))
'''
        new=old.replace('example", 2)', 'example", 4)').replace('example", -3)', 'example", -5)')
        script=self.add_pyscript(old);p=self.pyscript_proposal(script,new)
        expected=[['pyscript:status_demo:pyscript.status_demo_first','s|sensor.example|multiply|2','s|sensor.example|multiply|4'],
                  ['pyscript:status_demo:pyscript.status_demo_second','s|input_number.example|multiply|-3','s|input_number.example|multiply|-5']]
        self.assertEqual(pyscript_effects('pyscript/status_demo.py',old.encode(),new.encode()),expected)
        self.assertEqual(effect_dependencies(expected),{'sensor.example','input_number.example'})
        self.backup(p,'1'*64); req={'proposal':p,'kind':'APPLY','checkpoint':'1'*64}
        self.assertEqual(self.invoke('plan',req)['effects'],expected)
        result=self.apply(req);self.assertEqual(result['status'],'FILES_VERIFIED');self.assertFalse(result['ha_activation_verified'])
        self.assertEqual(script.read_text(),new)
        self.approved.append(self.ids['beta']);self.install('beta','2'*64);later=self.paths['beta'].read_bytes()
        self.invoke('recovery-backup',{'request':'3'*64,'parent':result['revision'],'proposal':p,'password':self.password})
        restore={'proposal':p,'kind':'RESTORE','checkpoint':'3'*64}
        self.assertEqual(self.invoke('plan',restore)['effects'],[[name,after,before] for name,before,after in expected])
        self.assertEqual(self.apply(restore)['status'],'FILES_VERIFIED')
        self.assertEqual(script.read_text(),old);self.assertEqual(self.paths['beta'].read_bytes(),later)

    def test_pyscript_structured_signed_apply_restore(self):
        from hadc_companion.adapter_policy import pyscript_effects,effect_dependencies
        old='''@time_trigger("startup")
def publish_values():
    state.set("pyscript.status_demo", "Ready", new_attributes={"entries": [{"title": "Morning", "count": 2, "done": False, "note": None}], "total": 1})
'''
        new=old.replace('"Morning"','"Evening"').replace('"count": 2','"count": 3').replace('False','True')
        script=self.add_pyscript(old);p=self.pyscript_proposal(script,new)
        rows=pyscript_effects('pyscript/status_demo.py',old.encode(),new.encode())
        self.assertEqual(len(rows),1);self.assertEqual(rows[0][0],'pyscript:status_demo:pyscript.status_demo')
        self.assertEqual(json.loads(rows[0][1][2:]),{"state":"t|Ready","attributes":{"entries":[{"title":"Morning","count":2,"done":False,"note":None}],"total":1}})
        self.assertEqual(json.loads(rows[0][2][2:])["attributes"]["entries"][0]["title"],"Evening")
        self.assertEqual(effect_dependencies(rows),set())
        self.backup(p,'1'*64); req={'proposal':p,'kind':'APPLY','checkpoint':'1'*64}
        self.assertEqual(self.invoke('plan',req)['effects'],rows)
        result=self.apply(req);self.assertEqual(result['status'],'FILES_VERIFIED');self.assertFalse(result['ha_activation_verified'])
        self.assertEqual(script.read_text(),new)
        self.approved.append(self.ids['beta']);self.install('beta','2'*64);later=self.paths['beta'].read_bytes()
        self.invoke('recovery-backup',{'request':'3'*64,'parent':result['revision'],'proposal':p,'password':self.password})
        restore={'proposal':p,'kind':'RESTORE','checkpoint':'3'*64}
        self.assertEqual(self.invoke('plan',restore)['effects'],[[name,after,before] for name,before,after in rows])
        self.assertEqual(self.apply(restore)['status'],'FILES_VERIFIED')
        self.assertEqual(script.read_text(),old);self.assertEqual(self.paths['beta'].read_bytes(),later)

    def test_pyscript_structured_admission_boundary(self):
        from hadc_companion.adapter_policy import pyscript_effects,pyscript_outputs
        path='pyscript/status_demo.py'
        before='@time_trigger("startup")\ndef publish():\n    state.set("pyscript.status_demo", "Ready", new_attributes={"entries": [{"title": "Morning", "count": 2}], "total": 1})\n'
        after=before.replace('Morning','Evening')
        for candidate in (after.replace('new_attributes=','attributes='),after.replace('"total": 1','"other": 1'),
                          after.replace('"title": "Evening"','"title": "Evening", "title": "Duplicate"'),
                          after.replace('"count": 2','"token": 2'),after.replace('"count": 2','"count": 2.5'),
                          after.replace('"count": 2','"count": 1000000'),after.replace('"count": 2','"count": state.get("sensor.example")'),
                          after.replace('"count": 2','"count": [x for x in range(2)]'),
                          after.replace('"count": 2','"count": '+str(list(range(17)))),
                          after.replace('"count": 2','"count": '+('['*7)+'0'+(']'*7)),
                          after.replace('"Evening"','"https://example.invalid"'),after.replace('"Evening"','"'+'x'*121+'"'),
                          after.replace('"Ready"','float(state.get("sensor.example"))'),
                          after.replace(', new_attributes={"entries": [{"title": "Evening", "count": 2}], "total": 1}',''),
                          after.replace('"total": 1','"entity_picture": 1')):
            with self.subTest(candidate=candidate),self.assertRaises(CandidateError):pyscript_effects(path,before.encode(),candidate.encode())
        with self.assertRaises(CandidateError):
            pyscript_outputs(path,after.split('    ')[1].encode())
        reordered=before.replace('{"title": "Morning", "count": 2}','{"count": 2, "title": "Morning"}')
        with self.assertRaises(CandidateError):pyscript_effects(path,before.encode(),reordered.encode())
        changed=after.replace('[{"title": "Evening", "count": 2}]','[]').replace('"total": 1','"total": -1')
        self.assertEqual(json.loads(pyscript_effects(path,before.encode(),changed.encode())[0][2][2:])["attributes"],{"entries":[],"total":-1})
        swedish=after.replace('Evening','Kväll')
        self.assertEqual(json.loads(pyscript_effects(path,before.encode(),swedish.encode())[0][2][2:])["attributes"]["entries"][0]["title"],"Kväll")

    def test_pyscript_attribute_signed_apply_restore(self):
        from hadc_companion.adapter_policy import pyscript_effects,effect_dependencies
        old='''def scale(reading, factor):
    return reading * factor

@time_trigger("startup")
@state_trigger("sensor.example.data", "input_number.example.level")
def publish_values():
    reading = float(state.get("sensor.example.data")["homes"][10]["total"])
    state.set("pyscript.status_demo_first", scale(reading, 2))
    state.set("pyscript.status_demo_second", float(state.get("input_number.example.level")) + 1)
'''
        new=old.replace('scale(reading, 2)','scale(reading, 4)').replace('level")) + 1','level")) + 3')
        script=self.add_pyscript(old);p=self.pyscript_proposal(script,new)
        expected=[['pyscript:status_demo:pyscript.status_demo_first','a|sensor.example|data.homes.10.total|multiply|2','a|sensor.example|data.homes.10.total|multiply|4'],
                  ['pyscript:status_demo:pyscript.status_demo_second','a|input_number.example|level|add|1','a|input_number.example|level|add|3']]
        self.assertEqual(pyscript_effects('pyscript/status_demo.py',old.encode(),new.encode()),expected)
        self.assertEqual(effect_dependencies(expected),{'sensor.example','input_number.example'})
        self.backup(p,'1'*64); req={'proposal':p,'kind':'APPLY','checkpoint':'1'*64}
        self.assertEqual(self.invoke('plan',req)['effects'],expected)
        result=self.apply(req);self.assertEqual(result['status'],'FILES_VERIFIED');self.assertFalse(result['ha_activation_verified'])
        self.assertEqual(script.read_text(),new)
        self.approved.append(self.ids['beta']);self.install('beta','2'*64);later=self.paths['beta'].read_bytes()
        self.invoke('recovery-backup',{'request':'3'*64,'parent':result['revision'],'proposal':p,'password':self.password})
        restore={'proposal':p,'kind':'RESTORE','checkpoint':'3'*64}
        self.assertEqual(self.invoke('plan',restore)['effects'],[[name,after,before] for name,before,after in expected])
        self.assertEqual(self.apply(restore)['status'],'FILES_VERIFIED')
        self.assertEqual(script.read_text(),old);self.assertEqual(self.paths['beta'].read_bytes(),later)

    def test_pyscript_attribute_admission_boundary(self):
        from hadc_companion.adapter_policy import pyscript_effects,pyscript_outputs
        path='pyscript/status_demo.py'
        old='''@time_trigger("startup")
@state_trigger("sensor.example.data")
def publish_values():
    state.set("pyscript.status_demo_value", float(state.get("sensor.example.data")["itemsList"][0]["price"]) * 2)
'''
        new=old.replace('* 2','* 3')
        for index in range(16):
            previous=old.replace('[0]',f'[{index}]');candidate=new.replace('[0]',f'[{index}]')
            self.assertEqual(pyscript_effects(path,previous.encode(),candidate.encode())[0][1],f'a|sensor.example|data.itemsList.{index}.price|multiply|2')
        for candidate in (new.replace('[0]','[1]'),new.replace('[0]','[-1]'),new.replace('[0]','[16]'),new.replace('[0]','[True]'),
                          new.replace('[0]','[index]'),new.replace('[0]','[0:1]'),new.replace('[0]','[0x0]'),
                          new.replace('["price"]','["other"]'),new.replace('["price"]','["token"]'),
                          new.replace('["price"]','["keys"]'),new.replace('["price"]','["price"][0][0][0][0][0]'),
                          new.replace('sensor.example.data','sensor.example.other'),new.replace('sensor.example.data','sensor.example'),
                          new.replace('@state_trigger("sensor.example.data")','@state_trigger("sensor.example")'),
                          new.replace(' * 3',' * 3 + 1'),new.replace('state.get','state.getattr'),
                          new.replace('float(state.get("sensor.example.data")["itemsList"][0]["price"])','float(state.get("sensor.example"))')):
            with self.subTest(candidate=candidate),self.assertRaises(CandidateError):pyscript_effects(path,old.encode(),candidate.encode())
        with self.assertRaises(CandidateError):
            pyscript_outputs(path,b'state.set("pyscript.status_demo_value", float(state.get("sensor.example.data")))')

    def test_literal_table_pyscript_admission_and_rejections(self):
        from hadc_companion.adapter_policy import pyscript_effects,pyscript_outputs
        path='pyscript/status_demo.py'
        old='''@time_trigger("startup")
def publish_values():
    for target, value in [("pyscript.status_demo_label", "Ready"), ("pyscript.status_demo_other", "Idle")]:
        state.set(target, value)
'''
        new=old.replace('"Ready"','"Active"').replace('"Idle"','"Done"')
        self.assertEqual(pyscript_effects(path,old.encode(),new.encode()),[
            ['pyscript:status_demo:pyscript.status_demo_label','t|Ready','t|Active'],
            ['pyscript:status_demo:pyscript.status_demo_other','t|Idle','t|Done']])
        numeric=old.replace('"Ready"','2').replace('"Idle"','-3')
        self.assertEqual(pyscript_outputs(path,numeric.encode())[1]['pyscript.status_demo_other'],('n|-3',None))
        # Exactly equivalent explicitly spelled-out publications qualify too.
        expanded='''@time_trigger("startup")
def publish_values():
    state.set("pyscript.status_demo_label", "Active")
    state.set("pyscript.status_demo_other", "Done")
'''
        self.assertEqual(pyscript_effects(path,old.encode(),expanded.encode()),pyscript_effects(path,old.encode(),new.encode()))
        cases=[new.replace('[("pyscript.status_demo_label", "Active"), ("pyscript.status_demo_other", "Done")]','get_rows()'),
               new.replace('[("pyscript.status_demo_label", "Active"), ("pyscript.status_demo_other", "Done")]','[]'),
               new.replace('"Done"','task.sleep(1)'),new.replace('"Done"','True'),
               new.replace('target, value','target, target'),new.replace('target, value','state, value'),
               new.replace('state.set(target, value)','light.turn_on(target, value)'),
               new.replace('state.set(target, value)','state.set(target, "Fixed")'),
               new.replace('state.set(target, value)','state.set(target, value)\n        task.sleep(1)'),
               new+'    else:\n        state.set("pyscript.status_demo_other", "Other")\n',
               new+'    state.set("pyscript.status_demo_extra", "Other")\n',
               new.replace('pyscript.status_demo_other','pyscript.status_demo_label'),
               new.replace('pyscript.status_demo_other','pyscript.other'),
               new.replace('    for','    value = "Before"\n    for'),
               new.replace('("pyscript.status_demo_other", "Done")','("pyscript.status_demo_other", "Done", 1)'),
               new.replace('[("pyscript.status_demo_label", "Active"), ("pyscript.status_demo_other", "Done")]','['+', '.join(f'("pyscript.status_demo_{i}", "Done")' for i in range(17))+']')]
        for candidate in cases:
            with self.subTest(candidate=candidate),self.assertRaises(CandidateError):pyscript_outputs(path,candidate.encode())
        for candidate in (new.replace('pyscript.status_demo_other','pyscript.status_demo_extra'),
                          new.replace('("pyscript.status_demo_label", "Active"), ("pyscript.status_demo_other", "Done")','("pyscript.status_demo_other", "Done"), ("pyscript.status_demo_label", "Active")')):
            with self.subTest(candidate=candidate),self.assertRaises(CandidateError):pyscript_effects(path,old.encode(),candidate.encode())

    def test_template_update_duplicate_package_identity_denied(self):
        (self.root/'configuration.yaml').write_text('template: !include_dir_merge_list hadc-managed/\nhomeassistant:\n  packages: !include_dir_named packages/\n')
        (self.root/'packages').mkdir()
        (self.root/'packages/example.yaml').write_text("template:\n  - sensor:\n      - name: Duplicate\n        unique_id: alpha_measurement\n        state: '{{ 2 }}'\n")
        p=self.proposal(['alpha']);self.backup(p,'1'*64)
        with self.assertRaisesRegex(CandidateError,'SCOPE_RUNTIME_IDENTITY_UNCONFIRMED'):
            self.invoke('plan',{'proposal':p,'kind':'APPLY','checkpoint':'1'*64})
        self.assertEqual(self.paths['alpha'].read_bytes(),self.originals['alpha'])

    def test_binary_template_create_and_inverse_presence(self):
        p=self.create_proposal();op=p['files'][0];path=self.root/op['relative_path'];self.approved.append(op['source_id_sha256'])
        op['source_text']="- sensor:\n  - name: Example\n    unique_id: new_display_measurement\n    state: "+json.dumps("{{ 3 if is_state('input_boolean.example', 'on') else 4 }}")+"\n"
        self.backup(p,'1'*64); req={'proposal':p,'kind':'APPLY','checkpoint':'1'*64}
        self.assertEqual(self.invoke('plan',req)['effects'],[['new_display_measurement','absent','bn|input_boolean.example|3|4']])
        result=self.apply(req);self.assertEqual(result['status'],'FILES_VERIFIED');self.assertEqual(path.read_text(),op['source_text'])
        self.invoke('recovery-backup',{'request':'2'*64,'parent':result['revision'],'proposal':p,'password':self.password})
        restore={'proposal':p,'kind':'RESTORE','checkpoint':'2'*64}
        self.assertEqual(self.invoke('plan',restore)['effects'],[['new_display_measurement','bn|input_boolean.example|3|4','absent']])
        self.assertEqual(self.apply(restore)['status'],'FILES_VERIFIED');self.assertFalse(path.exists())

    def test_rest_duplicate_package_identity_denied(self):
        path=self.add_rest();old=path.read_bytes()
        with (self.root/'configuration.yaml').open('a') as f:f.write('homeassistant:\n  packages: !include_dir_named packages/\n')
        (self.root/'packages').mkdir()
        (self.root/'packages/example.yaml').write_text('sensor:\n  - platform: rest\n    unique_id: external_reading\n    resource: https://example.invalid/duplicate\n')
        p=self.rest_proposal(path,[0,'sensor',0,'value_template'],'{{ 3 }}');self.backup(p,'1'*64)
        with self.assertRaisesRegex(CandidateError,'SCOPE_RUNTIME_IDENTITY_UNCONFIRMED'):
            self.invoke('plan',{'proposal':p,'kind':'APPLY','checkpoint':'1'*64})
        self.assertEqual(path.read_bytes(),old)

    def test_pyscript_cross_file_output_reference_denied(self):
        path=self.add_pyscript();old=path.read_bytes()
        (path.parent/'other.py').write_text('state.set("pyscript.status_demo_value", 9)\n')
        p=self.pyscript_proposal(path,'state.set("pyscript.status_demo_value", 7)\n');self.backup(p,'1'*64)
        with self.assertRaisesRegex(CandidateError,'SCOPE_RUNTIME_IDENTITY_UNCONFIRMED'):
            self.invoke('plan',{'proposal':p,'kind':'APPLY','checkpoint':'1'*64})
        self.assertEqual(path.read_bytes(),old)

    def test_mixed_template_rest_pyscript_files_single_signed_group(self):
        rest=self.add_rest();script=self.add_pyscript()
        originals=[x.read_bytes() for x in (self.paths['alpha'],rest,script)]
        p=self.proposal(['alpha']);p['files']+=self.rest_proposal(rest,[0,'sensor',0,'value_template'],'{{ 3 }}')['files']
        p['files']+=self.pyscript_proposal(script,'state.set("pyscript.status_demo_value", 7)\n')['files']
        self.backup(p,'1'*64);req={'proposal':p,'kind':'APPLY','checkpoint':'1'*64}
        self.assertEqual(self.invoke('plan',req)['effects'],[['alpha_measurement','n|2','n|3'],['pyscript:status_demo:pyscript.status_demo_value','n|2','n|7'],['rest:external_reading','n|2','n|3']])
        r=self.apply(req);self.assertEqual(r['status'],'FILES_VERIFIED');self.assertEqual(len(r['files']),3)
        self.invoke('recovery-backup',{'request':'2'*64,'parent':r['revision'],'proposal':p,'password':self.password})
        self.assertEqual(self.apply({'proposal':p,'kind':'RESTORE','checkpoint':'2'*64})['status'],'FILES_VERIFIED')
        self.assertEqual([x.read_bytes() for x in (self.paths['alpha'],rest,script)],originals)

    def test_inline_package_template_and_rest_apply_restore_preserves_later_group(self):
        from hadc_companion.adapter_policy import assess
        rest=self.add_rest(); rest_before=rest.read_bytes()
        (self.root/'configuration.yaml').write_text(
            'template: !include hadc-managed/beta.yaml\n'
            'homeassistant:\n  packages:\n    example:\n'
            '      template: !include hadc-managed/alpha.yaml\n'
            '      rest: !include rest.yaml\n')
        p=self.proposal(['alpha']);p['files']+=self.rest_proposal(rest,[0,'sensor',0,'value_template'],'{{ 3 }}')['files']
        self.approved.append(self.ids['beta'])
        review=assess(self.root,p,self.target,self.approved,[],allow_extended=True)
        self.assertTrue(review['in_local_scope']);self.assertFalse(review['write_authorized'])
        self.backup(p,'1'*64); req={'proposal':p,'kind':'APPLY','checkpoint':'1'*64}
        self.assertEqual(self.invoke('plan',req)['effects'],[['alpha_measurement','n|2','n|3'],['rest:external_reading','n|2','n|3']])
        result=self.apply(req);self.assertEqual(result['status'],'FILES_VERIFIED')
        self.assertIn(b'{{ 3 }}',rest.read_bytes());self.assertIn(b'{{ 3 }}',self.paths['alpha'].read_bytes())
        self.install('beta','2'*64);later=self.paths['beta'].read_bytes()
        self.invoke('recovery-backup',{'request':'3'*64,'parent':result['revision'],'proposal':p,'password':self.password})
        self.assertEqual(self.apply({'proposal':p,'kind':'RESTORE','checkpoint':'3'*64})['status'],'FILES_VERIFIED')
        self.assertEqual(rest.read_bytes(),rest_before);self.assertEqual(self.paths['alpha'].read_bytes(),self.originals['alpha'])
        self.assertEqual(self.paths['beta'].read_bytes(),later)
        self.assertTrue(self.invoke('history',{})['revisions'][0]['head_sources_match'])

    def test_inline_package_merge_list_owner_and_nested_impostor(self):
        from hadc_companion.adapter_policy import assess
        root=self.root/'configuration.yaml'
        root.write_text('homeassistant:\n  packages:\n    example:\n      template: !include_dir_merge_list hadc-managed/\n')
        p=self.proposal(['alpha'])
        self.assertTrue(assess(self.root,p,self.target,self.approved,[],allow_extended=True)['in_local_scope'])
        # CREATE still requires the dedicated top-level merge-list owner.
        with self.assertRaisesRegex(CandidateError,'SCOPE_INCLUDE_OWNER_UNPROVEN'):
            prepare(self.root,self.create_proposal(),self.target)
        root.write_text('homeassistant:\n  packages:\n    example:\n      arbitrary:\n        template: !include_dir_merge_list hadc-managed/\n')
        p=self.proposal(['alpha'])
        with self.assertRaisesRegex(CandidateError,'SCOPE_INCLUDE_OWNER_UNPROVEN'):
            assess(self.root,p,self.target,self.approved,[],allow_extended=True)
        self.assertEqual(self.paths['alpha'].read_bytes(),self.originals['alpha'])

    def test_labelled_other_yaml_duplicate_template_identity_denied_before_review_and_plan(self):
        from hadc_companion.adapter_policy import assess
        with (self.root/'configuration.yaml').open('a') as f:f.write('template additional: !include second.yaml\n')
        (self.root/'second.yaml').write_text("- sensor:\n  - unique_id: alpha_measurement\n    state: '{{ 2 }}'\n")
        self.assertEqual(next(row for row in discover(self.root)['files'] if row['path']=='second.yaml')['scopes'],['OTHER'])
        p=self.proposal(['alpha'])
        with self.assertRaisesRegex(CandidateError,'SCOPE_RUNTIME_IDENTITY_UNCONFIRMED'):
            assess(self.root,p,self.target,allow_extended=True)
        self.backup(p,'1'*64)
        with self.assertRaisesRegex(CandidateError,'SCOPE_RUNTIME_IDENTITY_UNCONFIRMED'):
            self.invoke('plan',{'proposal':p,'kind':'APPLY','checkpoint':'1'*64})
        self.assertEqual(self.paths['alpha'].read_bytes(),self.originals['alpha'])

    def test_labelled_other_yaml_duplicate_rest_and_create_identity_denied(self):
        from hadc_companion.adapter_policy import assess
        rest=self.add_rest();before=rest.read_bytes()
        with (self.root/'configuration.yaml').open('a') as f:f.write('sensor additional: !include second.yaml\n')
        (self.root/'second.yaml').write_text('- platform: rest\n  unique_id: external_reading\n  resource: https://example.invalid/duplicate\n')
        p=self.rest_proposal(rest,[0,'sensor',0,'value_template'],'{{ 3 }}')
        with self.assertRaisesRegex(CandidateError,'SCOPE_RUNTIME_IDENTITY_UNCONFIRMED'):
            assess(self.root,p,self.target,allow_extended=True)
        self.backup(p,'1'*64)
        with self.assertRaisesRegex(CandidateError,'SCOPE_RUNTIME_IDENTITY_UNCONFIRMED'):
            self.invoke('plan',{'proposal':p,'kind':'APPLY','checkpoint':'1'*64})
        (self.root/'second.yaml').write_text('- platform: template\n  unique_id: new_display_measurement\n')
        p=self.create_proposal();self.approved.append(p['files'][0]['source_id_sha256'])
        with self.assertRaisesRegex(CandidateError,'SCOPE_RUNTIME_IDENTITY_UNCONFIRMED'):
            assess(self.root,p,self.target,allow_extended=True)
        self.assertFalse((self.root/p['files'][0]['relative_path']).exists())
        self.assertEqual(rest.read_bytes(),before)

    def test_identity_read_requires_exact_graph_and_selected_bytes(self):
        from hadc_companion.adapter_policy import verify_runtime_sources
        graph=graph_sha256(discover(self.root))
        file=(self.ids['alpha'],'hadc-managed/alpha.yaml','TEMPLATE',self.originals['alpha'],self.originals['alpha'].replace(b'{{ 2 }}',b'{{ 3 }}'))
        effects=[['alpha_measurement','n|2','n|3']]
        verify_runtime_sources(self.root,[file],effects,expected_graph=graph)
        with self.assertRaisesRegex(CandidateError,'SCOPE_GRAPH_CHANGED'):
            verify_runtime_sources(self.root,[file],effects,expected_graph='0'*64)
        with self.assertRaisesRegex(CandidateError,'SCOPE_GRAPH_CHANGED'):
            verify_runtime_sources(self.root,[file[:3]+(file[3]+b'# different\n',file[4])],effects,expected_graph=graph)

    def test_identity_read_opaque_uid_denied_without_secret_resolution(self):
        from hadc_companion.adapter_policy import assess
        with (self.root/'configuration.yaml').open('a') as f:f.write('sensor additional: !include second.yaml\n')
        (self.root/'second.yaml').write_text('- platform: rest\n  unique_id: !secret example_uid\n')
        (self.root/'secrets.yaml').write_text('example_uid: alpha_measurement\n')
        p=self.proposal(['alpha'])
        with self.assertRaisesRegex(CandidateError,'SCOPE_RUNTIME_IDENTITY_UNCONFIRMED'):
            assess(self.root,p,self.target,allow_extended=True)
        self.assertNotIn('secrets.yaml',{f['path'] for f in discover(self.root)['files']})

    def test_identity_read_empty_and_unrelated_acyclic_alias_not_edit_scope(self):
        from hadc_companion.adapter_policy import assess
        with (self.root/'configuration.yaml').open('a') as f:f.write('sensor additional: !include second.yaml\nscript: !include empty.yaml\n')
        (self.root/'empty.yaml').write_text('# no entries\n')
        other=self.root/'second.yaml';other.write_text('- &sample\n  unique_id: unrelated_measurement\n- *sample\n')
        p=self.proposal(['alpha'])
        self.assertTrue(assess(self.root,p,self.target,self.approved,[],allow_extended=True)['in_local_scope'])
        other.write_bytes(other.read_bytes().replace(b'unrelated_measurement',b'alpha_measurement'))
        p=self.proposal(['alpha'])
        with self.assertRaisesRegex(CandidateError,'SCOPE_RUNTIME_IDENTITY_UNCONFIRMED'):
            assess(self.root,p,self.target,allow_extended=True)

    def test_identity_read_unselected_bytes_bound_to_graph_even_if_final_graph_same(self):
        from hadc_companion.adapter_policy import verify_runtime_sources
        graph=graph_sha256(discover(self.root))
        row=(self.ids['alpha'],'hadc-managed/alpha.yaml','TEMPLATE',self.originals['alpha'],self.originals['alpha'].replace(b'{{ 2 }}',b'{{ 3 }}'))
        effects=[['alpha_measurement','n|2','n|3']]
        from hadc_companion.source_graph_review import read_file as actual_read
        def changed(fd,path):
            raw=actual_read(fd,path)
            return raw+b'# changed read\n' if path=='hadc-managed/beta.yaml' else raw
        with patch('hadc_companion.adapter_policy.read_file',changed),self.assertRaisesRegex(CandidateError,'SCOPE_GRAPH_CHANGED'):
            verify_runtime_sources(self.root,[row],effects,expected_graph=graph)
        self.assertEqual(graph_sha256(discover(self.root)),graph)

    def test_extended_adapters_require_separate_local_opt_in_and_revocation(self):
        from hadc_companion.isolated_broker import scope
        path=self.add_pyscript();old=path.read_bytes()
        p=self.pyscript_proposal(path,'state.set("pyscript.status_demo_value", 7)\n')
        with self.assertRaisesRegex(CandidateError,'SCOPE_EXTENDED_ADAPTERS_NOT_ENABLED'):scope(self.root,p,self.target)
        self.assertTrue(scope(self.root,p,self.target,allow_extended=True).candidates)
        self.backup(p,'1'*64);req={'proposal':p,'kind':'APPLY','checkpoint':'1'*64}
        self.extended=False
        with self.assertRaisesRegex(CandidateError,'SCOPE_EXTENDED_ADAPTERS_NOT_ENABLED'):self.invoke('plan',req)
        self.assertEqual(path.read_bytes(),old)
        self.extended=True;r=self.apply(req);self.extended=False
        self.assertEqual(self.invoke('history',{})['revisions'][0]['revision'],r['revision'])
        with self.assertRaisesRegex(CandidateError,'SCOPE_EXTENDED_ADAPTERS_NOT_ENABLED'):
            self.invoke('recovery-backup',{'request':'2'*64,'parent':r['revision'],'proposal':p,'password':self.password})
