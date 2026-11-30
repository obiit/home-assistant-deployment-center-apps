import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from hadc_companion.file_candidate_review import SourceBinding,TemplateEdit,digest,materialize_yaml
from hadc_companion.file_revision_vault import source_id
from hadc_companion.file_transaction_rehearsal import (OfflineTransaction,RehearsalJournal,TransactionError,
    canonical_plan, REVIEW_DOMAIN, EXECUTE_DOMAIN)

class SimulatedProcessDeath(BaseException):pass

class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        root=Path(self.tmp.name);self.pairs=[]
        for i in (1,2,3):
            original=f'- resource: https://example.invalid/PRIVATE_TOKEN\n  sensor:\n    - unique_id: stable{i}\n      value_template: "{{{{ 1 }}}}"\n'.encode()
            name=f'rest{i}.yaml';(root/name).write_bytes(original)
            c=materialize_yaml(root,SourceBinding(name,digest(original),'REST'),(TemplateEdit((0,'sensor',0,'value_template'),digest(b'{{ 1 }}'),'{{ 2 }}'),))
            self.pairs.append((c,original))
        self.key=ec.generate_private_key(ec.SECP256R1());self.public=self.key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        self.engine=OfflineTransaction(tuple(self.pairs),self.public,'a'*64,'b'*64,'c'*64,'cp-fixture','d'*64,'e'*64);self.addCleanup(self.engine.close)
        self.ids=[source_id(c) for c,_ in self.pairs]
        self.plan={'schema':'hadc.offline-file-transaction.v1','kind':'APPLY','target_sha256':'a'*64,'proposal_sha256':'b'*64,
            'source_graph_sha256':'c'*64,'checkpoint_id':'cp-fixture','checkpoint_sha256':'d'*64,'parent_sha256':'e'*64,
            'key_sha256':digest(self.public),'nonce':'a'*32,'expires_unix':int(time.time())+200,'operations':[
              {'source_id_sha256':ident,'original_sha256':digest(original),'candidate_sha256':digest(c.candidate_bytes),
               'depends_on':self.ids[i-1:i] if i else []} for i,(ident,(c,original)) in enumerate(zip(self.ids,self.pairs))]}
    def sign(self,plan,domain):
        r,s=decode_dss_signature(self.key.sign(domain+canonical_plan(plan),ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32,'big')+s.to_bytes(32,'big')
    def execute(self,plan=None,**kw):
        p=plan or self.plan
        return self.engine.execute(p,self.sign(p,REVIEW_DOMAIN),self.sign(p,EXECUTE_DOMAIN),**kw)
    def restoration(self,result):
        return {**self.plan,'kind':'RESTORE','parent_sha256':result['plan_sha256'],'nonce':'b'*32,'operations':[
            {**op,'original_sha256':op['candidate_sha256'],'candidate_sha256':op['original_sha256'],
             'depends_on':[self.ids[i+1]] if i+1<len(self.ids) else []}
            for i,op in reversed(list(enumerate(self.plan['operations'])))]}
    def test_apply_and_separately_signed_reverse_restore(self):
        r=self.execute();self.assertEqual(r['status'],'FIXTURE_VERIFIED')
        self.assertEqual([x['status'] for x in r['operations']],['VERIFIED']*3)
        self.assertFalse(r['write_authorized']);self.assertFalse(r['full_backup_verified']);self.assertNotIn('PRIVATE_TOKEN',json.dumps(r))
        for ident,(c,_) in zip(self.ids,self.pairs):self.assertEqual((self.engine._fixture/ident).read_bytes(),c.candidate_bytes)
        reopened=RehearsalJournal(self.engine.journal.root);self.assertEqual(reopened.report(r['plan_sha256']),r)
        with self.assertRaisesRegex(TransactionError,'PARENT_REVISION_MISMATCH'):self.execute()
        restored=self.execute(self.restoration(r));self.assertEqual(restored['status'],'FIXTURE_VERIFIED')
        for ident,(_,original) in zip(self.ids,self.pairs):self.assertEqual((self.engine._fixture/ident).read_bytes(),original)
        self.assertEqual([o['source_id_sha256'] for o in restored['operations']],list(reversed(self.ids)))
    def test_signature_domain_separation_and_binding(self):
        review=self.sign(self.plan,REVIEW_DOMAIN)
        with self.assertRaisesRegex(TransactionError,'SIGNATURE_INVALID'):self.engine.execute(self.plan,review,review)
        for key in ('target_sha256','proposal_sha256','source_graph_sha256','checkpoint_sha256'):
            with self.assertRaisesRegex(TransactionError,'CONTEXT_BINDING_MISMATCH'):self.execute({**self.plan,key:'f'*64})
        with self.assertRaisesRegex(TransactionError,'PLAN_EXPIRED'):self.execute({**self.plan,'expires_unix':0})
        with self.assertRaisesRegex(TransactionError,'DEPENDENCY_ORDER_INVALID'):canonical_plan({**self.plan,'operations':list(reversed(self.plan['operations']))})
        for ident,(_,original) in zip(self.ids,self.pairs):self.assertEqual((self.engine._fixture/ident).read_bytes(),original)
    def test_race_stops_dependents_no_auto_rollback(self):
        def race(pos,fd,name):
            if pos==1:
                f=os.open(name,os.O_WRONLY|os.O_TRUNC,dir_fd=fd)
                with os.fdopen(f,'wb') as s:s.write(b'EXTERNAL EDIT')
        r=self.execute(_before_exchange=race);self.assertEqual(r['status'],'MANUAL_HOLD')
        self.assertEqual([x['status'] for x in r['operations']],['VERIFIED','DISPATCHED','PENDING'])
        self.assertEqual((self.engine._fixture/self.ids[2]).read_bytes(),self.pairs[2][1])
        self.assertTrue(any(p.read_bytes()==b'EXTERNAL EDIT' for p in self.engine._fixture.glob('.hadc-stage-*')))
        with self.assertRaisesRegex(TransactionError,'PREVIOUS_TRANSACTION_HOLD'):self.execute(self.restoration(r))
    def test_crash_after_dispatch_intent_reopens_as_hold(self):
        def die(pos,fd,name):raise SimulatedProcessDeath()
        with self.assertRaises(SimulatedProcessDeath):self.execute(_before_exchange=die)
        ident=digest(EXECUTE_DOMAIN+canonical_plan(self.plan))
        r=RehearsalJournal(self.engine.journal.root).report(ident)
        self.assertEqual(r['status'],'MANUAL_HOLD');self.assertEqual(r['journal_status'],'RUNNING')
        self.assertEqual([x['status'] for x in r['operations']],['DISPATCHED','PENDING','PENDING'])
        self.assertFalse(r['automatic_retry_authorized'])
        with self.assertRaisesRegex(TransactionError,'PREVIOUS_TRANSACTION_HOLD'):self.execute()
    def test_restore_drift_and_invalid_reverse_dependency_block(self):
        r=self.execute();p=self.restoration(r)
        p['operations'][1]['depends_on']=[]
        with self.assertRaisesRegex(TransactionError,'RESTORE_DEPENDENCY_MISMATCH'):self.execute(p)
        p=self.restoration(r);(self.engine._fixture/self.ids[0]).write_bytes(b'external')
        with self.assertRaisesRegex(TransactionError,'SOURCE_DRIFT_OR_METADATA_CHANGED'):self.execute(p)
        self.assertEqual((self.engine._fixture/self.ids[0]).read_bytes(),b'external')
    def test_nonce_reuse_restore_rejected(self):
        r=self.execute();p=self.restoration(r);p['nonce']=self.plan['nonce']
        with self.assertRaisesRegex(TransactionError,'PLAN_OR_NONCE_REUSED'):self.execute(p)
    def test_final_bundle_check_catches_prior_operation_drift(self):
        def race(pos,fd,name):
            if pos==2:(self.engine._fixture/self.ids[0]).write_bytes(b'new external edit')
        r=self.execute(_before_exchange=race);self.assertEqual(r['status'],'MANUAL_HOLD')
        self.assertEqual([x['status'] for x in r['operations']],['VERIFIED']*3)
        self.assertFalse(r['rollback_authorized'])
    @unittest.skipUnless(hasattr(os,'fork'),'requires Linux process fixture')
    def test_actual_process_exit_prevents_new_transaction(self):
        pid=os.fork()
        if pid==0:
            try:
                self.execute(_before_exchange=lambda *_:os._exit(77))
            except BaseException:os._exit(78)
            os._exit(79)
        _,status=os.waitpid(pid,0);self.assertEqual(os.waitstatus_to_exitcode(status),77)
        ident=digest(EXECUTE_DOMAIN+canonical_plan(self.plan))
        r=RehearsalJournal(self.engine.journal.root).report(ident)
        self.assertEqual(r['fault_code'],'UNCONFIRMED_AFTER_START');self.assertTrue(r['fixture_may_have_changed'])
        with self.assertRaisesRegex(TransactionError,'PERSISTENT_TRANSACTION_HOLD'):
            self.execute({**self.plan,'nonce':'c'*32})
    def test_preimage_journal_tamper_is_not_reported_as_verified(self):
        import sqlite3
        from contextlib import closing
        r=self.execute()
        with closing(sqlite3.connect(self.engine.journal.path)) as db:
            with db:db.execute('UPDATE operations SET original=? WHERE position=0',(b'tampered',))
        with self.assertRaisesRegex(TransactionError,'JOURNAL_PAYLOAD_INTEGRITY_FAILED'):
            RehearsalJournal(self.engine.journal.root).report(r['plan_sha256'])
    def test_mixed_prepared_bundle_materializes_executes_and_restores(self):
        import test_file_bundle_review as fixtures
        # Reuse the existing mixed REST, template, Pyscript proposal fixture.
        from hadc_companion.file_bundle_review import prepare
        fixture=fixtures.FileBundleTests('test_cohesive_preview_preserves_all_sources');fixture.setUp();self.addCleanup(fixture.tearDown)
        bundle=prepare(fixture.root,fixture.proposal,'a'*64)
        pairs=tuple((c,fixture.snapshot[c.binding.relative_path]) for c in bundle.candidates)
        with OfflineTransaction(pairs,self.public,bundle.target_sha256,bundle.proposal_sha256,bundle.graph_sha256,'cp-fixture','d'*64,'e'*64) as engine:
            ids=[source_id(c) for c,_ in pairs]
            p={**self.plan,'proposal_sha256':bundle.proposal_sha256,'source_graph_sha256':bundle.graph_sha256,'operations':[
                {'source_id_sha256':ident,'original_sha256':digest(original),'candidate_sha256':digest(c.candidate_bytes),
                 'depends_on':ids[i-1:i] if i else []} for i,(ident,(c,original)) in enumerate(zip(ids,pairs))]}
            def run(plan):return engine.execute(plan,self.sign(plan,REVIEW_DOMAIN),self.sign(plan,EXECUTE_DOMAIN))
            result=run(p);self.assertEqual(result['status'],'FIXTURE_VERIFIED')
            for ident,(c,_) in zip(ids,pairs):self.assertEqual((engine._fixture/ident).read_bytes(),c.candidate_bytes)
            reverse={**p,'kind':'RESTORE','nonce':'d'*32,'parent_sha256':result['plan_sha256'],'operations':[
                {**op,'original_sha256':op['candidate_sha256'],'candidate_sha256':op['original_sha256'],
                 'depends_on':[ids[i+1]] if i+1<len(ids) else []} for i,op in reversed(list(enumerate(p['operations'])))]}
            self.assertEqual(run(reverse)['status'],'FIXTURE_VERIFIED')
            for ident,(_,original) in zip(ids,pairs):self.assertEqual((engine._fixture/ident).read_bytes(),original)
        self.assertEqual(fixture.snapshot,{p.relative_to(fixture.root).as_posix():p.read_bytes() for p in fixture.root.rglob('*') if p.is_file()})
