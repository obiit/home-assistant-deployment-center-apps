import hashlib
import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path
from hadc_companion.app import CompanionContext,CompanionServer
from hadc_companion.file_candidate_review import digest
from hadc_companion.source_content_review import collect

class FileBundleApiTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();root=Path(self.temp.name)
        self.config=root/'config';self.config.mkdir();data=root/'data';data.mkdir()
        (self.config/'configuration.yaml').write_text('template: !include t.yaml\n')
        self.source=self.config/'t.yaml';self.source.write_text('- sensor:\n    - state: "{{ 1 }}"\n')
        self.original=self.source.read_bytes()
        self.ctx=CompanionContext(self.config,data,2048,15,10,'a'*64,True,True,True)
        self.token=self.ctx.pairing.pair(self.ctx.pairing.code)
        self.pairing=digest(self.token.encode());self.user='1'*32
        self.server=CompanionServer(('127.0.0.1',0),self.ctx)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        review=collect(self.config,include_content=True)
        f=next(f for f in review['sources'] if f['relative_path']=='t.yaml')
        self.proposal={'schema':'hadc.file-change-proposal.v1','target_sha256':'b'*64,'source_graph_sha256':review['source_graph_sha256'],
            'files':[{'operation':'EDIT_TEMPLATE_SCALARS','source_id_sha256':f['source_id_sha256'],'original_sha256':f['original_sha256'],
                'edits':[{'operation':'REPLACE_SCALAR','node_path':[0,'sensor',0,'state'],'old_scalar_sha256':digest(b'{{ 1 }}'),'new_template':'{{ 2 }}'}]}]}
    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.thread.join(2);self.temp.cleanup()
    def ticket(self):
        probe=self.ctx.target_probe
        start=probe.begin({'target_sha256':'b'*64,'ha_user_sha256':digest(self.user.encode())},self.pairing)
        c=start['challenge'];p=probe.ingress({'challenge':c},'172.30.32.2',self.user,self.pairing)
        return probe.finish({'challenge':c,'proof':p['proof']},self.pairing)['challenge_sha256']
    def request(self,body,token=None):
        c=http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=5)
        try:
            c.request('POST','/api/v1/target-file-candidate-review',body if isinstance(body,str) else json.dumps(body),
                      headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'} if token else {})
            r=c.getresponse();return r.status,json.loads(r.read())
        finally:c.close()
    def test_fresh_ticket_single_use_no_write(self):
        body={'target_sha256':'b'*64,'challenge_sha256':self.ticket(),'proposal':self.proposal}
        self.assertEqual(self.request(body)[0],401)
        status,report=self.request(body,self.token);self.assertEqual(status,200)
        self.assertEqual(report['status'],'READ_ONLY_CANDIDATES_MATERIALIZED');self.assertFalse(report['write_authorized'])
        self.assertNotIn('{{ 2 }}',json.dumps(report));self.assertEqual(self.source.read_bytes(),self.original)
        self.assertEqual(self.request(body,self.token)[0],409)
    def test_disabled_invalid_json_and_changed_source_blocked(self):
        body={'target_sha256':'b'*64,'challenge_sha256':self.ticket(),'proposal':self.proposal}
        self.ctx.enable_source_content_review=False;self.assertEqual(self.request(body,self.token)[0],403)
        self.ctx.enable_source_content_review=True
        self.assertEqual(self.request('{"proposal":1,"proposal":2}',self.token)[0],400)
        self.source.write_bytes(self.original+b'# outside edit\n')
        status,report=self.request(body,self.token);self.assertEqual(status,409)
        self.assertEqual(report['error']['code'],'FILE_BUNDLE_SOURCE_GRAPH_CHANGED')
        self.assertEqual(self.source.read_bytes(),self.original+b'# outside edit\n')
