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

    def _direct_proposal(self, filename='template.yaml', value='{{ 1 }}', extra=''):
        self.source.write_text('template: !include '+filename+'\n'+extra)
        path=self.config/filename
        path.write_text('- sensor:\n  - unique_id: sample\n    state: "{{ 0 }}"\n')
        graph=collect(self.config,include_content=True)
        row=next(row for row in graph['sources'] if row['relative_path']==filename)
        p=copy.deepcopy(self.proposal);p['source_graph_sha256']=graph['source_graph_sha256']
        p['files'][0].update(source_id_sha256=row['source_id_sha256'],original_sha256=row['original_sha256'])
        p['files'][0]['edits'][0].update(node_path=[0,'sensor',0,'state'],new_template=value)
        return p,path

    def test_adapter_review_reports_same_path_and_dependency_boundaries_as_broker(self):
        path='/api/v1/target-file-adapter-review'
        for name,value,expected in (
                ('template.yaml','{{ 1 }}','SCOPED_STRUCTURE_OBSERVED'),
                ('unconfined.yaml','{{ 1 }}','REVISION_OS_SCOPE_UNAVAILABLE'),
                ('template.yaml',"{{ states('sensor.example') | float(0) }}",'SCOPE_DEPENDENCY_CHANGED')):
            with self.subTest(expected=expected):
                p,source=self._direct_proposal(name,value);before=source.read_bytes()
                status,reply=self.post({**self.ticket(),'proposal':p},path=path)
                self.assertEqual(status,200,reply);self.assertEqual(reply['policy']['code'],expected)
                self.assertFalse(reply['policy']['write_authorized'] or reply['candidate']['write_authorized'])
                self.assertEqual(source.read_bytes(),before)

    def test_literal_table_pyscript_review_opt_in_and_policy_boundary(self):
        directory=self.config/'pyscript';directory.mkdir()
        source=directory/'status_demo.py'
        original='''@time_trigger("startup")
@state_trigger("sensor.example")
def publish_values():
    for target, source, factor in [("pyscript.status_demo_value", "sensor.example", 2)]:
        state.set(target, float(state.get(source)) * factor)
'''
        source.write_text(original)
        graph=collect(self.config,include_content=True)
        row=next(row for row in graph['sources'] if row['relative_path']=='pyscript/status_demo.py')
        proposal={'schema':'hadc.file-change-proposal.v1','target_sha256':'a'*64,
            'source_graph_sha256':graph['source_graph_sha256'],'files':[{
                'operation':'REPLACE_PYSCRIPT','source_id_sha256':row['source_id_sha256'],
                'original_sha256':row['original_sha256'],'source_text':original.replace('example", 2)','example", 3)')}]}
        path='/api/v1/target-file-adapter-review'
        status,reply=self.post({**self.ticket(),'proposal':proposal},path=path)
        self.assertEqual(status,200,reply);self.assertEqual(reply['policy']['code'],'SCOPE_EXTENDED_ADAPTERS_NOT_ENABLED')
        (self.ctx.data_root/'options.json').write_text(json.dumps({'enable_extended_file_adapters':True}))
        request={**self.ticket(),'proposal':proposal}
        status,reply=self.post(request,path=path)
        self.assertEqual(status,200,reply);self.assertEqual(reply['policy']['code'],'SCOPED_STRUCTURE_OBSERVED')
        self.assertEqual(reply['policy']['dependencies'],['sensor.example'])
        self.assertFalse(reply['candidate']['write_authorized'] or reply['policy']['write_authorized'])
        self.assertEqual(self.post(request,path=path)[0],409)
        proposal['files'][0]['source_text']=original.replace('[("pyscript.status_demo_value", "sensor.example", 2)]','get_rows()')
        status,reply=self.post({**self.ticket(),'proposal':proposal},path=path)
        self.assertEqual(status,200,reply);self.assertEqual(reply['policy']['code'],'SCOPE_EDIT_UNQUALIFIED')
        self.assertEqual(reply['policy']['dependencies'],[])
        self.assertFalse(reply['candidate']['write_authorized'] or reply['policy']['write_authorized'])
        self.assertEqual(source.read_text(),original)

    def test_pyscript_structured_review_opt_in_and_policy_boundary(self):
        directory=self.config/'pyscript';directory.mkdir()
        source=directory/'status_demo.py'
        original='@time_trigger("startup")\ndef publish():\n    state.set("pyscript.status_demo", "Ready", new_attributes={"entries": [{"count": 1}]})\n'
        source.write_text(original)
        graph=collect(self.config,include_content=True)
        row=next(row for row in graph['sources'] if row['relative_path']=='pyscript/status_demo.py')
        proposal={'schema':'hadc.file-change-proposal.v1','target_sha256':'a'*64,
            'source_graph_sha256':graph['source_graph_sha256'],'files':[{
                'operation':'REPLACE_PYSCRIPT','source_id_sha256':row['source_id_sha256'],
                'original_sha256':row['original_sha256'],'source_text':original.replace('"count": 1','"count": 2')}]}
        path='/api/v1/target-file-adapter-review'
        status,reply=self.post({**self.ticket(),'proposal':proposal},path=path)
        self.assertEqual(status,200,reply);self.assertEqual(reply['policy']['code'],'SCOPE_EXTENDED_ADAPTERS_NOT_ENABLED')
        (self.ctx.data_root/'options.json').write_text(json.dumps({'enable_extended_file_adapters':True}))
        status,reply=self.post({**self.ticket(),'proposal':proposal},path=path)
        self.assertEqual(status,200,reply);self.assertEqual(reply['policy']['code'],'SCOPED_STRUCTURE_OBSERVED')
        self.assertEqual(reply['policy']['dependencies'],[])
        self.assertFalse(reply['candidate']['write_authorized'] or reply['policy']['write_authorized'])
        proposal['files'][0]['source_text']=original.replace('"entries"','"other"')
        status,reply=self.post({**self.ticket(),'proposal':proposal},path=path)
        self.assertEqual(status,200,reply);self.assertEqual(reply['policy']['code'],'SCOPE_EDIT_UNQUALIFIED')
        self.assertFalse(reply['candidate']['write_authorized'] or reply['policy']['write_authorized'])
        self.assertEqual(source.read_text(),original)

    def test_pyscript_attribute_review_opt_in_and_policy_boundary(self):
        directory=self.config/'pyscript';directory.mkdir()
        source=directory/'status_demo.py'
        original='''@time_trigger("startup")
@state_trigger("sensor.example.data")
def publish_values():
    state.set("pyscript.status_demo_value", float(state.get("sensor.example.data")["valuesList"][10]) * 2)
'''
        source.write_text(original)
        graph=collect(self.config,include_content=True)
        row=next(row for row in graph['sources'] if row['relative_path']=='pyscript/status_demo.py')
        proposal={'schema':'hadc.file-change-proposal.v1','target_sha256':'a'*64,
            'source_graph_sha256':graph['source_graph_sha256'],'files':[{
                'operation':'REPLACE_PYSCRIPT','source_id_sha256':row['source_id_sha256'],
                'original_sha256':row['original_sha256'],'source_text':original.replace('* 2','* 3')}]}
        path='/api/v1/target-file-adapter-review'
        status,reply=self.post({**self.ticket(),'proposal':proposal},path=path)
        self.assertEqual(status,200,reply);self.assertEqual(reply['policy']['code'],'SCOPE_EXTENDED_ADAPTERS_NOT_ENABLED')
        (self.ctx.data_root/'options.json').write_text(json.dumps({'enable_extended_file_adapters':True}))
        status,reply=self.post({**self.ticket(),'proposal':proposal},path=path)
        self.assertEqual(status,200,reply);self.assertEqual(reply['policy']['code'],'SCOPED_STRUCTURE_OBSERVED')
        self.assertEqual(reply['policy']['dependencies'],['sensor.example'])
        self.assertFalse(reply['candidate']['write_authorized'] or reply['policy']['write_authorized'])
        proposal['files'][0]['source_text']=original.replace('[10]','[11]').replace('* 2','* 3')
        status,reply=self.post({**self.ticket(),'proposal':proposal},path=path)
        self.assertEqual(status,200,reply);self.assertEqual(reply['policy']['code'],'SCOPE_EDIT_UNQUALIFIED')
        self.assertFalse(reply['candidate']['write_authorized'] or reply['policy']['write_authorized'])
        self.assertEqual(source.read_text(),original)

    def test_rest_append_review_opt_in_and_presence_boundary(self):
        self._rest_append_review(False)

    def test_graphql_append_review_opt_in_and_presence_boundary(self):
        self._rest_append_review(True)

    def _rest_append_review(self,graphql):
        from hadc_companion.file_candidate_review import _nodes
        from hadc_companion.yaml_node_review import raw_span
        source=self.config/'rest.yaml'
        self.source.write_text(self.source.read_text()+'rest: !include rest.yaml\n')
        old={'name':'Reading','unique_id':'external_reading','value_template':'{{ value_json.temperature }}','json_attributes':['temperature']}
        new={'name':'New','unique_id':'new_reading','value_template':'{{ value_json.temperature | float(0) * 2 }}','json_attributes':['temperature']}
        source.write_text('- resource: https://example.invalid/data\n  method: GET\n  sensor: '+json.dumps([old])+'\n')
        if graphql:
            request=json.dumps({'query':'{ temperature }'})
            source.write_text(source.read_text().replace('method: GET','method: POST\n  headers:\n    Content-Type: application/json\n  payload: '+json.dumps(request)))
        original=source.read_bytes();graph=collect(self.config,include_content=True)
        row=next(row for row in graph['sources'] if row['relative_path']=='rest.yaml')
        raw=raw_span(source.read_text(),_nodes(source.read_text())[(0,'sensor')])
        proposal={'schema':'hadc.file-change-proposal.v1','target_sha256':'a'*64,
            'source_graph_sha256':graph['source_graph_sha256'],'files':[{
                'operation':'REPLACE_YAML_NODES','source_id_sha256':row['source_id_sha256'],
                'original_sha256':row['original_sha256'],'edits':[{'operation':'REPLACE_NODE','node_path':[0,'sensor'],
                    'original_fragment_sha256':digest(raw.encode()),'replacement_json':json.dumps([old,new])}]}]}
        path='/api/v1/target-file-adapter-review'
        status,reply=self.post({**self.ticket(),'proposal':proposal},path=path)
        self.assertEqual(status,200,reply);self.assertEqual(reply['policy']['code'],'SCOPE_EXTENDED_ADAPTERS_NOT_ENABLED')
        (self.ctx.data_root/'options.json').write_text(json.dumps({'enable_extended_file_adapters':True}))
        request={**self.ticket(),'proposal':proposal};status,reply=self.post(request,path=path)
        self.assertEqual(status,200,reply);self.assertEqual(reply['policy']['code'],'SCOPED_STRUCTURE_OBSERVED')
        self.assertEqual(reply['candidate']['files'][0]['policy_status'],'EXPLICIT_REST_GRAPHQL_SENSOR_APPEND_V1' if graphql else 'EXPLICIT_REST_SENSOR_APPEND_V1')
        self.assertFalse(reply['candidate']['write_authorized'] or reply['policy']['write_authorized'])
        self.assertEqual(self.post(request,path=path)[0],409)
        proposal['files'][0]['edits'][0]['replacement_json']=json.dumps([new,old])
        status,reply=self.post({**self.ticket(),'proposal':proposal},path=path)
        self.assertEqual(status,200,reply);self.assertEqual(reply['policy']['code'],'SCOPE_EDIT_UNQUALIFIED')
        self.assertEqual(source.read_bytes(),original)

    def test_rest_response_review_opt_in_and_witness_boundary(self):
        source=self.config/'rest.yaml'
        self.source.write_text(self.source.read_text()+'rest: !include rest.yaml\n')
        value="{{ value_json['temperature'] | float(0) }}"
        source.write_text('- resource: https://example.invalid/data\n  sensor:\n  - unique_id: external_reading\n    value_template: '+json.dumps(value)+'\n    json_attributes: [temperature, humidity]\n')
        original=source.read_bytes()
        graph=collect(self.config,include_content=True)
        row=next(row for row in graph['sources'] if row['relative_path']=='rest.yaml')
        proposal={'schema':'hadc.file-change-proposal.v1','target_sha256':'a'*64,
            'source_graph_sha256':graph['source_graph_sha256'],'files':[{
                'operation':'EDIT_TEMPLATE_SCALARS','source_id_sha256':row['source_id_sha256'],
                'original_sha256':row['original_sha256'],'edits':[{'operation':'REPLACE_SCALAR',
                    'node_path':[0,'sensor',0,'value_template'],'old_scalar_sha256':digest(value.encode()),
                    'new_template':value.replace('float(0)','float(0) * 2')}]}]}
        path='/api/v1/target-file-adapter-review'
        status,reply=self.post({**self.ticket(),'proposal':proposal},path=path)
        self.assertEqual(status,200,reply);self.assertEqual(reply['policy']['code'],'SCOPE_EXTENDED_ADAPTERS_NOT_ENABLED')
        (self.ctx.data_root/'options.json').write_text(json.dumps({'enable_extended_file_adapters':True}))
        request={**self.ticket(),'proposal':proposal}
        status,reply=self.post(request,path=path)
        self.assertEqual(status,200,reply);self.assertEqual(reply['policy']['code'],'SCOPED_STRUCTURE_OBSERVED')
        self.assertFalse(reply['candidate']['write_authorized'] or reply['policy']['write_authorized'])
        self.assertEqual(reply['policy']['dependencies'],[]);self.assertEqual(self.post(request,path=path)[0],409)
        proposal['files'][0]['edits'][0]['new_template']=value.replace("['temperature']","['humidity']")
        status,reply=self.post({**self.ticket(),'proposal':proposal},path=path)
        self.assertEqual(status,200,reply);self.assertEqual(reply['policy']['code'],'SCOPE_EDIT_UNQUALIFIED')
        self.assertFalse(reply['candidate']['write_authorized'] or reply['policy']['write_authorized'])
        self.assertEqual(source.read_bytes(),original)

    def test_nested_rest_review_opt_in_and_witness_boundary(self):
        source=self.config/'rest.yaml'
        self.source.write_text(self.source.read_text()+'rest: !include rest.yaml\n')
        value="{{ value_json['data'].viewer.homes[0].currentSubscription['priceInfo'].current.total | float(0) }}"
        source.write_text('- resource: https://example.invalid/data\n  sensor:\n  - unique_id: external_reading\n    value_template: '+json.dumps(value)+'\n    json_attributes: [data, humidity]\n')
        original=source.read_bytes()
        graph=collect(self.config,include_content=True)
        row=next(row for row in graph['sources'] if row['relative_path']=='rest.yaml')
        proposal={'schema':'hadc.file-change-proposal.v1','target_sha256':'a'*64,
            'source_graph_sha256':graph['source_graph_sha256'],'files':[{
                'operation':'EDIT_TEMPLATE_SCALARS','source_id_sha256':row['source_id_sha256'],
                'original_sha256':row['original_sha256'],'edits':[{'operation':'REPLACE_SCALAR',
                    'node_path':[0,'sensor',0,'value_template'],'old_scalar_sha256':digest(value.encode()),
                    'new_template':value.replace('float(0)','float(0) * 2')}]}]}
        path='/api/v1/target-file-adapter-review'
        status,reply=self.post({**self.ticket(),'proposal':proposal},path=path)
        self.assertEqual(status,200,reply);self.assertEqual(reply['policy']['code'],'SCOPE_EXTENDED_ADAPTERS_NOT_ENABLED')
        (self.ctx.data_root/'options.json').write_text(json.dumps({'enable_extended_file_adapters':True}))
        request={**self.ticket(),'proposal':proposal}
        status,reply=self.post(request,path=path)
        self.assertEqual(status,200,reply);self.assertEqual(reply['policy']['code'],'SCOPED_STRUCTURE_OBSERVED')
        self.assertFalse(reply['candidate']['write_authorized'] or reply['policy']['write_authorized'])
        self.assertEqual(reply['policy']['dependencies'],[]);self.assertEqual(self.post(request,path=path)[0],409)
        proposal['files'][0]['edits'][0]['new_template']=value.replace("[0]","[1]")
        status,reply=self.post({**self.ticket(),'proposal':proposal},path=path)
        self.assertEqual(status,200,reply);self.assertEqual(reply['policy']['code'],'SCOPE_EDIT_UNQUALIFIED')
        self.assertFalse(reply['candidate']['write_authorized'] or reply['policy']['write_authorized'])
        self.assertEqual(source.read_bytes(),original)

    def test_adapter_review_duplicate_identity_is_candidate_only(self):
        (self.config/'extra.yaml').write_text('- sensor:\n  - unique_id: sample\n    state: "{{ 0 }}"\n')
        p,source=self._direct_proposal(extra='template additional: !include extra.yaml\n');before=source.read_bytes()
        status,reply=self.post({**self.ticket(),'proposal':p},path='/api/v1/target-file-adapter-review')
        self.assertEqual(status,200,reply)
        self.assertEqual(reply['policy']['code'],'SCOPE_RUNTIME_IDENTITY_UNCONFIRMED')
        self.assertFalse(reply['policy']['write_authorized'] or reply['candidate']['write_authorized'])
        self.assertEqual(source.read_bytes(),before)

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
