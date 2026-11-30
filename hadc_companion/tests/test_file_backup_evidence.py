"""HTTP integration with real candidate materialization and synthetic Supervisor responses."""
import copy
from datetime import datetime, timezone
import io
import json
import http.client
import unittest
from unittest.mock import Mock
from hadc_companion.backup import SupervisorBackupClient, SupervisorBackupError
from hadc_companion.file_candidate_review import digest
from test_file_bundle_review_api import FileBundleApiTests


class FileBackupEvidenceTests(unittest.TestCase):
    # Reuse only the isolated setup/teardown and ticket generator, not tests.
    setUp = FileBundleApiTests.setUp
    tearDown = FileBundleApiTests.tearDown
    ticket = FileBundleApiTests.ticket
    post = FileBundleApiTests.post

    def evidence(self):
        status, receipt = self.post({**self.ticket(),'proposal':self.proposal})
        self.assertEqual(status,200)
        self.archive = b'synthetic archive bytes only'
        self.backup = Mock(spec=SupervisorBackupClient)
        self.ctx.backups = self.backup
        self.meta = {'slug':'abc','type':'full','protected':True,'homeassistant_exclude_database':False,
                     'content':{'homeassistant':True},'date':datetime.now(timezone.utc).isoformat()}
        self.backup.get_backup_evidence_metadata.side_effect=lambda _:copy.deepcopy(self.meta)
        self.backup.open_download.side_effect=lambda *a,**k:io.BytesIO(self.archive)
        return {**self.ticket(),'evidence':{'proposal':self.proposal,'backup_slug':'abc',
            'archive_sha256':digest(self.archive),'archive_size_bytes':len(self.archive),
            'expected_files':[{k:f[k] for k in ('source_id_sha256','original_sha256','candidate_sha256')} for f in receipt['files']]}}

    def request(self,p,auth=True):
        c=http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=5)
        try:
            c.request('POST','/api/v1/target-file-backup-evidence',json.dumps(p),{'Authorization':'Bearer '+self.token} if auth else {})
            r=c.getresponse();return r.status,json.loads(r.read())
        finally:c.close()

    def test_archive_and_candidates_match_without_write_grant(self):
        p=self.evidence(); status,r=self.request(p)
        self.assertEqual(status,200,r);self.assertTrue(r['supervisor_archive_hash_matched'])
        self.assertEqual(r['archive_sha256'],digest(self.archive));self.assertEqual(r['files'],p['evidence']['expected_files'])
        for flag in ('source_preimages_verified_in_archive','backup_created_after_review_verified','restore_executed','configuration_mount_verified','ha_candidate_validated','write_authorized','rollback_authorized','automatic_retry_authorized'):
            self.assertIs(r[flag],False)
        self.assertEqual(self.backup.get_backup_evidence_metadata.call_count,2)
        self.backup.create_full_backup.assert_not_called();self.assertEqual(self.source.read_bytes(),self.original)
        self.assertEqual(self.request(p)[0],409)
        self.assertNotIn('new_template',json.dumps(r));self.assertNotIn(p['challenge_sha256'],json.dumps(r))

    def test_auth_and_opt_in(self):
        p=self.evidence();self.assertEqual(self.request(p,False)[0],401)
        self.ctx.enable_source_content_review=False;self.assertEqual(self.request(p)[0],403)
        self.backup.open_download.assert_not_called()

    def test_missing_database_metadata_is_unknown(self):
        p=self.evidence();del self.meta['homeassistant_exclude_database']
        status,r=self.request(p);self.assertEqual(status,409);self.assertEqual(r['error']['code'],'BACKUP_METADATA_UNPROVEN')
        self.backup.open_download.assert_not_called()

    def test_false_metadata_and_ambiguous_type_are_rejected(self):
        for key,val in [('protected','true'),('homeassistant_exclude_database',True),('type','partial')]:
            with self.subTest(key=key):
                p=self.evidence();self.meta[key]=val;self.assertEqual(self.request(p)[0],409)
                self.backup.open_download.assert_not_called()

    def test_wrong_hash_and_size(self):
        for key,val in [('archive_sha256','0'*64),('archive_size_bytes',1),('archive_size_bytes',100)]:
            with self.subTest(key=key,val=val):
                p=self.evidence();p['evidence'][key]=val;self.assertEqual(self.request(p)[0],409)
                self.assertEqual(self.source.read_bytes(),self.original)

    def test_external_edit_during_download(self):
        p=self.evidence()
        def read(*args,**kwargs):
            self.source.write_bytes(self.original+b'# external change\n');return io.BytesIO(self.archive)
        self.backup.open_download.side_effect=read
        self.assertEqual(self.request(p)[0],409);self.assertEqual(self.source.read_bytes(),self.original+b'# external change\n')

    def test_wrong_candidate_blocks_before_backup_download(self):
        p=self.evidence();p['evidence']['expected_files'][0]['candidate_sha256']='0'*64
        self.assertEqual(self.request(p)[0],409);self.backup.open_download.assert_not_called()

    def test_backup_change_during_read(self):
        p=self.evidence()
        def read(*args,**kwargs):
            self.meta['protected']=False;return io.BytesIO(self.archive)
        self.backup.open_download.side_effect=read
        self.assertEqual(self.request(p)[0],409)

    def test_error_is_sanitized(self):
        p=self.evidence();self.backup.open_download.side_effect=SupervisorBackupError('ERROR','PRIVATE_AUTH_TOKEN')
        status,r=self.request(p);self.assertEqual(status,503,r.get("error",{}).get("code"));self.assertNotIn('PRIVATE_AUTH_TOKEN',json.dumps(r))
        self.assertEqual(self.request(p)[0],409)

# unittest discovery must not collect the imported base class again.
del FileBundleApiTests
