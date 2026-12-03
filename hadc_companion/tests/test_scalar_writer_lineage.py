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
