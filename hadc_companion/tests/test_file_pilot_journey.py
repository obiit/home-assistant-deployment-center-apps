"""Single multi-stage acceptance rehearsal, not a live HA acceptance test.

Uses real Companion HTTP handlers, temporary config fixtures and signed isolated
exchanges. HA ingress identity, Supervisor backup and HA runtime are NOT real.
"""
from datetime import datetime, timezone
import copy
import hashlib
import http.client
import io
import json
from pathlib import Path
import secrets
import tarfile
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from hadc_companion.app import CompanionContext, CompanionServer
from hadc_companion.backup import SupervisorBackupClient
from hadc_companion.file_bundle_review import prepare, canonical
from hadc_companion.file_candidate_review import digest
from hadc_companion.file_revision_vault import source_id
from hadc_companion.file_transaction_rehearsal import OfflineTransaction, RehearsalJournal, canonical_plan, REVIEW_DOMAIN, EXECUTE_DOMAIN
from hadc_companion.target_identity_probe import SUPERVISOR_IP, sha
import test_file_bundle_review as fixtures


class MixedFilePilotJourneyTests(unittest.TestCase):
    def setUp(self):
        self.fixture=fixtures.FileBundleTests('test_cohesive_preview_preserves_all_sources')
        self.fixture.setUp(); self.addCleanup(self.fixture.tearDown)
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        data=Path(self.temp.name)
        self.ctx=CompanionContext(self.fixture.root,data,2048,15,10,'a'*64,True,True,True)
        self.token=self.ctx.pairing.pair(self.ctx.pairing.code)
        self.server=CompanionServer(('127.0.0.1',0),self.ctx)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.addCleanup(self.stop)
        self.target='a'*64
        self.user='b'*32
        self.proposal=self.fixture.proposal
        self.key=ec.generate_private_key(ec.SECP256R1())
        self.public=self.key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    def stop(self):
        self.server.shutdown();self.server.server_close();self.thread.join(2)
    def request(self,path,payload):
        c=http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=8)
        try:
            c.request('POST',path,json.dumps(payload),{'Authorization':'Bearer '+self.token,'Content-Type':'application/json'})
            r=c.getresponse();return r.status,json.loads(r.read())
        finally:c.close()
    def ticket(self):
        pairing=sha(self.token);probe=self.ctx.target_probe
        status,r=self.request('/api/v1/target-probe/begin',{'target_sha256':self.target,'ha_user_sha256':sha(self.user)})
        self.assertEqual(status,200,r)
        challenge=r['challenge']
        proof=probe.ingress({'challenge':challenge},SUPERVISOR_IP,self.user,pairing)['proof']
        status,r=self.request('/api/v1/target-probe/finish',{'challenge':challenge,'proof':proof})
        self.assertEqual(status,200,r);self.assertFalse(r['write_authorized'])
        return {'target_sha256':self.target,'challenge_sha256':r['challenge_sha256']}
    def review(self):
        status,context=self.request('/api/v1/target-source-review',self.ticket())
        self.assertEqual(status,200,context);self.assertEqual(context['source_graph_sha256'],self.proposal['source_graph_sha256'])
        status,receipt=self.request('/api/v1/target-file-candidate-review',{**self.ticket(),'proposal':self.proposal})
        self.assertEqual(status,200,receipt);self.assertEqual(receipt['file_count'],3)
        self.assertEqual(receipt['proposal_sha256'],digest(canonical(self.proposal)))
        return receipt
    def backup_request(self,receipt):
        # A TAR-shaped synthetic fixture, NOT an actual HA archive; metadata and
        # payload readability do not prove encryption, contents or restoration.
        metadata={'slug':'pilot-fixture','type':'full','protected':True,
                  'homeassistant_exclude_database':False,'content':{'homeassistant':True},
                  'date':datetime.now(timezone.utc).isoformat()}
        stream=io.BytesIO()
        with tarfile.open(fileobj=stream,mode='w') as tar:
            for name,data in [('backup.json',json.dumps(metadata).encode()),('homeassistant.tar.gz',b'SYNTHETIC PAYLOAD NOT RESTORABLE')]:
                entry=tarfile.TarInfo(name);entry.size=len(data);tar.addfile(entry,io.BytesIO(data))
        archive=stream.getvalue();client=Mock(spec=SupervisorBackupClient);self.ctx.backups=client
        client.get_backup_evidence_metadata.side_effect=lambda _:copy.deepcopy(metadata)
        client.open_download.side_effect=lambda *a,**k:io.BytesIO(archive)
        payload={**self.ticket(),'evidence':{'proposal':self.proposal,'backup_slug':'pilot-fixture',
            'archive_sha256':digest(archive),'archive_size_bytes':len(archive),'expected_files':[
                {k:f[k] for k in ('source_id_sha256','original_sha256','candidate_sha256')} for f in receipt['files']]}}
        return payload
    def sign(self,plan,domain):
        r,s=decode_dss_signature(self.key.sign(domain+canonical_plan(plan),ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32,'big')+s.to_bytes(32,'big')
    def check_originals(self):
        self.assertEqual(self.fixture.snapshot,{p.relative_to(self.fixture.root).as_posix():p.read_bytes() for p in self.fixture.root.rglob('*') if p.is_file()})
    def test_export_review_backup_sign_exchange_restore_as_one_rehearsal(self):
        receipt=self.review();request=self.backup_request(receipt)
        status,backup=self.request('/api/v1/target-file-backup-evidence',request)
        self.assertEqual(status,200,backup);self.assertEqual(backup['files'],request['evidence']['expected_files'])
        self.assertFalse(backup['source_preimages_verified_in_archive']);self.assertFalse(backup['write_authorized'])
        bundle=prepare(self.fixture.root,self.proposal,self.target)
        pairs=tuple((c,self.fixture.snapshot[c.binding.relative_path]) for c in bundle.candidates)
        ids=[source_id(c) for c,_ in pairs]
        operations=[{**f,'depends_on':ids[i-1:i]} for i,f in enumerate(backup['files'])]
        parent='0'*64
        plan={'schema':'hadc.offline-file-transaction.v1','kind':'APPLY','target_sha256':backup['target_sha256'],
            'proposal_sha256':backup['proposal_sha256'],'source_graph_sha256':backup['source_graph_sha256'],
            'checkpoint_id':'cp-pilot-fixture','checkpoint_sha256':backup['archive_sha256'],'parent_sha256':parent,
            'key_sha256':digest(self.public),'nonce':secrets.token_hex(16),'expires_unix':int(time.time())+200,'operations':operations}
        with OfflineTransaction(pairs,self.public,self.target,bundle.proposal_sha256,bundle.graph_sha256,'cp-pilot-fixture',backup['archive_sha256'],parent) as engine:
            result=engine.execute(plan,self.sign(plan,REVIEW_DOMAIN),self.sign(plan,EXECUTE_DOMAIN))
            self.assertEqual(result['status'],'FIXTURE_VERIFIED');self.assertFalse(result['ha_write_performed'])
            self.assertEqual(RehearsalJournal(engine.journal.root).report(result['plan_sha256']),result)
            for ident,(candidate,_) in zip(ids,pairs):self.assertEqual((engine._fixture/ident).read_bytes(),candidate.candidate_bytes)
            restore={**plan,'kind':'RESTORE','parent_sha256':result['plan_sha256'],'nonce':secrets.token_hex(16),'operations':[
                {**op,'original_sha256':op['candidate_sha256'],'candidate_sha256':op['original_sha256'],
                 'depends_on':ids[i+1:i+2]} for i,op in reversed(list(enumerate(operations)))]}
            result=engine.execute(restore,self.sign(restore,REVIEW_DOMAIN),self.sign(restore,EXECUTE_DOMAIN))
            self.assertEqual(result['status'],'FIXTURE_VERIFIED');self.assertFalse(result['ha_activation_verified'])
            for ident,(_,original) in zip(ids,pairs):self.assertEqual((engine._fixture/ident).read_bytes(),original)
        self.check_originals();self.ctx.backups.create_full_backup.assert_not_called()
    def test_drift_between_review_and_backup_blocks_entire_journey(self):
        receipt=self.review();request=self.backup_request(receipt)
        path=self.fixture.root/'templates.yaml';new=path.read_bytes()+b'# external edit\n';path.write_bytes(new)
        status,r=self.request('/api/v1/target-file-backup-evidence',request)
        self.assertEqual(status,409,r);self.assertEqual(r['error']['code'],'FILE_BUNDLE_SOURCE_GRAPH_CHANGED')
        self.ctx.backups.open_download.assert_not_called();self.assertEqual(path.read_bytes(),new)
    def test_backup_for_different_candidate_cannot_enter_rehearsal(self):
        receipt=self.review();request=self.backup_request(receipt)
        request['evidence']['expected_files'][1]['candidate_sha256']='f'*64
        status,r=self.request('/api/v1/target-file-backup-evidence',request)
        self.assertEqual(status,409,r);self.assertEqual(r['error']['code'],'FILE_BACKUP_CANDIDATES_CHANGED')
        self.ctx.backups.open_download.assert_not_called();self.check_originals()
