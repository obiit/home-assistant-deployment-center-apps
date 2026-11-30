"""Published 0.2.0 backup contract carried forward into checkpoint 5.
All Supervisor calls are test fixtures; no live backup creation or download.
"""
import hashlib
import http.client
import io
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock
from hadc_companion.app import CompanionContext, CompanionServer
from hadc_companion.backup import SupervisorBackupClient, SupervisorBackupError

class BackupCompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();root=Path(self.temp.name)
        cfg=root/'config';cfg.mkdir();data=root/'data';data.mkdir()
        self.source=cfg/'configuration.yaml';self.source.write_text('template: []\n')
        self.ctx=CompanionContext(cfg,data,2048,15,10,'a'*64)
        self.token=self.ctx.pairing.pair(self.ctx.pairing.code)
        self.server=CompanionServer(('127.0.0.1',0),self.ctx)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.thread.join(2);self.temp.cleanup()
    def request(self,path,method='GET',payload=None,auth=True):
        c=http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=4)
        try:
            headers={'Authorization':'Bearer '+self.token} if auth else {}
            c.request(method,path,json.dumps(payload) if payload is not None else None,headers)
            r=c.getresponse();return r.status,r.read()
        finally:c.close()
    def test_backup_capability_and_authenticated_routes(self):
        self.assertEqual(self.request('/api/v1/backups',auth=False)[0],401)
        self.assertEqual(self.request('/api/v1/backups')[0],503)
        backup=Mock(spec=SupervisorBackupClient);self.ctx.backups=backup
        backup.list_backups.return_value=[{'slug':'abc'}]
        backup.get_backup.return_value={'slug':'abc'}
        backup.compute_download_sha256.return_value={'slug':'abc','sha256':'a'*64,'size_bytes':123}
        self.assertTrue(json.loads(self.request('/api/v1/info')[1])['capabilities']['backup_checkpoint_v1'])
        self.assertEqual(json.loads(self.request('/api/v1/backups')[1])['backups'],[{'slug':'abc'}])
        self.assertEqual(json.loads(self.request('/api/v1/backups/abc/info')[1])['backup']['slug'],'abc')
        self.assertEqual(json.loads(self.request('/api/v1/backups/abc/integrity')[1])['integrity']['sha256'],'a'*64)
        self.assertEqual(self.source.read_text(),'template: []\n')
    def test_checkpoint_contract_and_no_error_secret_reflection(self):
        b=Mock(spec=SupervisorBackupClient);self.ctx.backups=b;b.create_full_backup.return_value={'slug':'abc'}
        p={'name':'HADC test','password':'synthetic-test-password-only'}
        self.assertEqual(self.request('/api/v1/checkpoints','POST',p,False)[0],401)
        self.assertEqual(self.request('/api/v1/checkpoints','POST',{**p,'extra':True})[0],400)
        b.create_full_backup.assert_not_called()
        status,reply=self.request('/api/v1/checkpoints','POST',p);self.assertEqual(status,201)
        self.assertTrue(json.loads(reply)['policy']['database_included']);self.assertNotIn(p['password'].encode(),reply)
        b.create_full_backup.side_effect=SupervisorBackupError('SUPERVISOR_HTTP_ERROR','contains-private-credential')
        status,reply=self.request('/api/v1/checkpoints','POST',p);self.assertEqual(status,502);self.assertNotIn(b'contains-private-credential',reply)
        self.assertEqual(self.source.read_text(),'template: []\n')
    def test_published_backup_client_sha_and_full_request(self):
        requests=[]
        def opener(req,timeout):
            requests.append(req)
            if req.full_url.endswith('/download'):return io.BytesIO(b'archive-test-fixture')
            data={'slug':'abc'} if req.get_method()=='POST' else {'slug':'abc','content':{'homeassistant':True}}
            return io.BytesIO(json.dumps({'result':'ok','data':data}).encode())
        c=SupervisorBackupClient('test-token-only',opener=opener)
        self.assertEqual(c.create_full_backup('HADC test','synthetic-test-password-only')['slug'],'abc')
        body=json.loads(requests[0].data);self.assertIs(body['homeassistant_exclude_database'],False);self.assertIs(body['compressed'],True)
        self.assertEqual(c.compute_download_sha256('abc')['sha256'],hashlib.sha256(b'archive-test-fixture').hexdigest())
        with self.assertRaises(ValueError):c.get_backup('../escape')
