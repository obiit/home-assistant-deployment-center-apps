"""Exercise the real read-only HTTP handler, with a local ingress proof fixture.
No TLS/HA/Supervisor or production mount is simulated as verified.
"""
import copy
import hashlib
import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path

from hadc_companion.app import CompanionContext, CompanionServer
from hadc_companion.file_bundle_review import canonical
from hadc_companion.file_candidate_review import digest
from hadc_companion.source_content_review import collect
from hadc_companion.target_identity_probe import sha, SUPERVISOR_IP


class FileBundleApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.config = root / 'config'; self.config.mkdir()
        data = root / 'data'; data.mkdir()
        self.source = self.config / 'configuration.yaml'
        self.source.write_text('template:\n- sensor:\n  - unique_id: sample\n    state: "{{ 0 }}"\n')
        self.original = self.source.read_bytes()
        self.ctx = CompanionContext(self.config,data,2048,15,10,'a'*64)
        self.token = self.ctx.pairing.pair(self.ctx.pairing.code)
        self.ctx.enable_local_source_review = True
        self.ctx.enable_target_identity_probe = True
        self.ctx.enable_source_content_review = True
        self.server = CompanionServer(('127.0.0.1',0),self.ctx)
        self.thread = threading.Thread(target=self.server.serve_forever,daemon=True); self.thread.start()
        graph = collect(self.config,include_content=True)
        file = graph['sources'][0]
        self.proposal = {'schema':'hadc.file-change-proposal.v1','target_sha256':'a'*64,
            'source_graph_sha256':graph['source_graph_sha256'],'files':[{
            'operation':'EDIT_TEMPLATE_SCALARS','source_id_sha256':file['source_id_sha256'],
            'original_sha256':file['original_sha256'],'edits':[{'operation':'REPLACE_SCALAR',
            'node_path':['template',0,'sensor',0,'state'],'old_scalar_sha256':digest(b'{{ 0 }}'),
            'new_template':'{{ 1 }}'}]}]}
    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join(2); self.temp.cleanup()
    def ticket(self):
        pairing=hashlib.sha256(self.token.encode()).hexdigest(); user='b'*32
        probe=self.ctx.target_probe
        c=probe.begin({'target_sha256':'a'*64,'ha_user_sha256':sha(user)},pairing)['challenge']
        p=probe.ingress({'challenge':c},SUPERVISOR_IP,user,pairing)['proof']
        r=probe.finish({'challenge':c,'proof':p},pairing)
        return {'target_sha256':r['target_sha256'],'challenge_sha256':r['challenge_sha256']}
    def post(self,payload,authenticated=True,path="/api/v1/target-file-candidate-review"):
        conn=http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=4)
        try:
            body=payload if isinstance(payload,str) else json.dumps(payload)
            headers={'Content-Type':'application/json'}
            if authenticated: headers['Authorization']='Bearer '+self.token
            conn.request('POST',path,body,headers)
            res=conn.getresponse(); return res.status,json.loads(res.read())
        finally: conn.close()
    def test_completed_review_releases_lock_before_client_receives_receipt(self):
        from unittest.mock import patch
        from hadc_companion.app import CompanionRequestHandler
        original=CompanionRequestHandler._json
        available=[]
        def observe(handler,status,reply):
            free=self.ctx._source_review_lock.acquire(blocking=False)
            if free:self.ctx._source_review_lock.release()
            available.append(free)
            return original(handler,status,reply)
        with patch.object(CompanionRequestHandler,"_json",observe):
            packet={**self.ticket(),"proposal":self.proposal}
            self.assertEqual(self.post(packet)[0],200)
            self.assertEqual(self.post(packet)[0],409)
        self.assertEqual(available,[True,True])

    def test_exact_receipt_and_single_use(self):
        p={**self.ticket(),'proposal':self.proposal}
        status,reply=self.post(p);self.assertEqual(status,200,reply)
        self.assertEqual(reply['proposal_sha256'],digest(canonical(self.proposal)))
        self.assertEqual(reply['files'][0]['original_sha256'],digest(self.original))
        self.assertEqual(reply['config_access'],'READ_ONLY')
        for flag in ('write_authorized','rollback_authorized','full_backup_verified','ha_candidate_validated','dependency_order_verified'):
            self.assertIs(reply[flag],False)
        self.assertNotIn('source_text',json.dumps(reply));self.assertNotIn('new_template',json.dumps(reply));self.assertNotIn(p['challenge_sha256'],json.dumps(reply))
        self.assertEqual(self.post(p)[0],409);self.assertEqual(self.source.read_bytes(),self.original)
    def test_auth_opt_in_and_strict_json(self):
        p={**self.ticket(),'proposal':self.proposal}
        self.assertEqual(self.post(p,False)[0],401)
        self.ctx.enable_source_content_review=False
        self.assertEqual(self.post(p)[0],403)
        self.ctx.enable_source_content_review=True
        raw=json.dumps(p);raw=raw[:-1]+',"target_sha256":"'+('b'*64)+'"}'
        self.assertEqual(self.post(raw)[0],400)
        self.assertEqual(self.post(p)[0],200);self.assertEqual(self.source.read_bytes(),self.original)
    def test_wrong_target_and_drift_consume_ticket(self):
        wrong=copy.deepcopy(self.proposal);wrong['target_sha256']='b'*64
        p={**self.ticket(),'proposal':wrong};self.assertEqual(self.post(p)[0],409)
        p['proposal']=self.proposal;self.assertEqual(self.post(p)[0],409)
        p={**self.ticket(),'proposal':self.proposal}
        self.source.write_bytes(self.original+b'# external change\n');before=self.source.read_bytes()
        self.assertEqual(self.post(p)[0],409);self.assertEqual(self.source.read_bytes(),before)

    def test_modular_review_keeps_read_and_write_separate(self):
        path = "/api/v1/target-file-adapter-review"
        request = {**self.ticket(), "proposal":self.proposal}
        self.assertEqual(self.post(request, False, path)[0], 401)
        status, reply = self.post(request, path=path)
        self.assertEqual(status, 200, reply)
        self.assertEqual(reply["candidate"]["proposal_sha256"], digest(canonical(self.proposal)))
        self.assertFalse(reply["policy"]["write_authorized"])
        self.assertIn(reply["policy"]["code"], {"SCOPE_INCLUDE_OWNER_UNPROVEN", "SCOPE_EXECUTABLE_OR_ADAPTER_UNQUALIFIED"})
        self.assertEqual(self.post(request, path=path)[0], 409)
        self.assertEqual(self.source.read_bytes(), self.original)

    def test_generic_yaml_review_uses_existing_http_boundary_and_stays_read_only(self):
        from hadc_companion.file_candidate_review import _nodes
        from hadc_companion.yaml_node_review import raw_span
        p=copy.deepcopy(self.proposal); row=p['files'][0]; row['operation']='REPLACE_YAML_NODES'
        path=['template',0,'sensor']; text=self.original.decode(); raw=raw_span(text,_nodes(text)[tuple(path)])
        row['edits']=[{'operation':'REPLACE_NODE','node_path':path,'original_fragment_sha256':digest(raw.encode()),
                       'replacement_json':'[{"unique_id":"sample","state":"{{ 3 }}"}]'}]
        packet={**self.ticket(),'proposal':p}
        status,reply=self.post(packet,path='/api/v1/target-file-adapter-review')
        self.assertEqual(status,200,reply);self.assertEqual(reply['candidate']['files'][0]['policy_status'],'EXACT_YAML_NODE_DIFF_NOT_HA_VALIDATED')
        self.assertEqual(reply['policy']['code'],'SCOPE_EXECUTABLE_OR_ADAPTER_UNQUALIFIED')
        self.assertFalse(reply['candidate']['write_authorized']);self.assertFalse(reply['policy']['write_authorized'])
        self.assertEqual(self.post(packet,path='/api/v1/target-file-adapter-review')[0],409)
        self.assertEqual(self.source.read_bytes(),self.original)

    def test_unknown_operations_and_routes_fail_closed(self):
        from unittest.mock import patch
        proposal=copy.deepcopy(self.proposal)
        for unknown in ("UNSUPPORTED_OPERATION", [], None):
            proposal['files'][0]['operation']=unknown
            with patch('hadc_companion.file_bundle_review.discover') as discover:
                status,reply=self.post({**self.ticket(),'proposal':proposal})
                self.assertEqual(status,409,reply)
                self.assertEqual(reply['error']['code'],'FILE_BUNDLE_OPERATION_DENIED')
                discover.assert_not_called()
        status,reply=self.post({},path='/api/v1/unsupported-operation')
        self.assertEqual(status,404)
        self.assertEqual(reply['error']['code'],'NOT_FOUND')
        self.assertEqual(self.source.read_bytes(),self.original)

    def test_source_review_needs_no_fixed_asset_catalog(self):
        status,reply=self.post(self.ticket(),path='/api/v1/target-source-review')
        self.assertEqual(status,200,reply)
        self.assertNotIn('frontend_modules',reply)
        self.assertFalse(reply['write_authorized'])
        self.assertTrue(reply['sources'])
