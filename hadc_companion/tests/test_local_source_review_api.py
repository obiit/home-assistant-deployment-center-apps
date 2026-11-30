import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from hadc_companion.app import CompanionContext, CompanionServer, load_options

class LocalSourceReviewApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.config = self.root/'config'; self.config.mkdir()
        self.data = self.root/'data'; self.data.mkdir()
        (self.config/'configuration.yaml').write_text('rest: !include prices.yaml\n')
        (self.config/'prices.yaml').write_text('- resource: https://example.invalid/PRIVATE_TOKEN\n  headers:\n    Authorization: !secret PRIVATE_NAME\n')
        self.context = CompanionContext(self.config,self.data,2048,15,10,'a'*64)
        self.token = self.context.pairing.pair(self.context.pairing.code)
        self.server = CompanionServer(('127.0.0.1',0),self.context)
        self.thread = threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join(2)
        self.temp.cleanup()

    def request(self, token=None, method='GET'):
        connection = http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=3)
        try:
            connection.request(method,'/api/v1/local-source-review',headers={'Authorization':'Bearer '+token} if token else {})
            res=connection.getresponse(); return res.status,json.loads(res.read())
        finally:
            connection.close()

    def test_requires_auth_and_opt_in_and_is_read_only(self):
        self.assertEqual(self.request()[0],401)
        self.assertEqual(self.request(self.token)[0],403)
        self.context.enable_local_source_review=True
        status,report=self.request(self.token)
        self.assertEqual(status,200)
        self.assertTrue(report['same_graph_observed_twice'])
        self.assertFalse(report['target_identity_verified'])
        self.assertFalse(report['ai_export_authorized'])
        self.assertFalse(report['write_authorized'])
        self.assertNotIn('PRIVATE_',json.dumps(report))
        self.assertEqual(self.request(self.token,'POST')[0],404)
        self.assertIn('PRIVATE_TOKEN',(self.config/'prices.yaml').read_text())

    def test_drift_and_busy_fail_closed(self):
        self.context.enable_local_source_review=True
        with patch('hadc_companion.source_graph_review.discover',side_effect=[{'a':1},{'a':2}]):
            status,report=self.request(self.token)
            self.assertEqual(status,409)
            self.assertEqual(report['error']['code'],'SOURCE_REVIEW_CHANGED')
        with self.context._source_review_lock:
            self.assertEqual(self.request(self.token)[1]['error']['code'],'SOURCE_REVIEW_BUSY')

    def test_options_default_and_strict_boolean(self):
        self.assertIs(load_options(self.data)['enable_local_source_review'],False)
        for value in ('true',1,False,True):
            (self.data/'options.json').write_text(json.dumps({'enable_local_source_review':value}))
            self.assertIs(load_options(self.data)['enable_local_source_review'],value is True)
