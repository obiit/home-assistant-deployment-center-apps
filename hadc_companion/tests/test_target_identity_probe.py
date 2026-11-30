import json
import http.client
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from hadc_companion.target_identity_probe import TargetIdentityProbe, ProbeError, sha, SUPERVISOR_IP, IngressProbeServer

class TargetIdentityTests(unittest.TestCase):
    def setUp(self):
        self.now=10
        self.probe=TargetIdentityProbe(lambda:self.now)
        self.user='a'*32; self.pair='b'*64
        self.payload={'target_sha256':'c'*64,'ha_user_sha256':sha(self.user)}
    def begin(self):
        return self.probe.begin(self.payload,self.pair)['challenge']
    def test_two_channels_single_use_and_redacted_receipt(self):
        c=self.begin()
        proof=self.probe.ingress({'challenge':c},SUPERVISOR_IP,self.user,self.pair)['proof']
        with self.assertRaisesRegex(ProbeError,'ALREADY_ISSUED'):
            self.probe.ingress({'challenge':c},SUPERVISOR_IP,self.user,self.pair)
        result=self.probe.finish({'challenge':c,'proof':proof},self.pair)
        self.assertEqual(result['target_sha256'],'c'*64)
        self.assertFalse(result['write_authorized']); self.assertFalse(result['configuration_mount_verified'])
        for secret in (c,proof,self.user,self.pair):
            self.assertNotIn(secret,json.dumps(result))
        with self.assertRaisesRegex(ProbeError,'EXPIRED_OR_MISSING'):
            self.probe.finish({'challenge':c,'proof':proof},self.pair)
    def test_wrong_peer_user_and_pairing_rotation(self):
        c=self.begin()
        for ip,user,code in [('127.0.0.1',self.user,'PEER_REQUIRED'),(SUPERVISOR_IP,'d'*32,'USER_MISMATCH'),(SUPERVISOR_IP,'','USER_REQUIRED')]:
            with self.assertRaisesRegex(ProbeError,code):
                self.probe.ingress({'challenge':c},ip,user,self.pair)
        with self.assertRaisesRegex(ProbeError,'PAIRING_CHANGED'):
            self.probe.ingress({'challenge':c},SUPERVISOR_IP,self.user,'e'*64)
        with self.assertRaisesRegex(ProbeError,'EXPIRED_OR_MISSING'):
            self.probe.ingress({'challenge':c},SUPERVISOR_IP,self.user,self.pair)
    def test_busy_expiry_and_bad_proof_consumed(self):
        c=self.begin()
        with self.assertRaisesRegex(ProbeError,'BUSY'): self.begin()
        self.now+=46
        with self.assertRaisesRegex(ProbeError,'EXPIRED'): self.probe.ingress({'challenge':c},SUPERVISOR_IP,self.user,self.pair)
        c=self.begin()
        proof=self.probe.ingress({'challenge':c},SUPERVISOR_IP,self.user,self.pair)['proof']
        with self.assertRaisesRegex(ProbeError,'PROOF_INVALID'): self.probe.finish({'challenge':c,'proof':'0'*64},self.pair)
        with self.assertRaisesRegex(ProbeError,'EXPIRED_OR_MISSING'): self.probe.finish({'challenge':c,'proof':proof},self.pair)
    def test_bad_fields_and_direct_finish_without_ingress(self):
        with self.assertRaisesRegex(ProbeError,'SCHEMA'): self.probe.begin({**self.payload,'extra':'a'*64},self.pair)
        c=self.begin()
        with self.assertRaisesRegex(ProbeError,'PROOF_INVALID'): self.probe.finish({'challenge':c,'proof':'0'*64},self.pair)

class IngressTransportTests(unittest.TestCase):
    def test_authenticated_direct_and_distinct_listener(self):
        from hadc_companion.app import CompanionContext, CompanionServer
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); cfg=root/'config'; cfg.mkdir(); data=root/'data'; data.mkdir()
            (cfg/'configuration.yaml').write_text('template: []\n')
            ctx=CompanionContext(cfg,data,2048,15,10,'a'*64)
            token=ctx.pairing.pair(ctx.pairing.code)
            direct=CompanionServer(('127.0.0.1',0),ctx)
            ingress=IngressProbeServer(('127.0.0.1',0),ctx)
            threads=[threading.Thread(target=s.serve_forever,daemon=True) for s in (direct,ingress)]
            for t in threads: t.start()
            def post(server,path,payload,headers):
                conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=3)
                try:
                    conn.request('POST',path,json.dumps(payload),{'Content-Type':'application/json',**headers})
                    res=conn.getresponse(); return res.status,json.loads(res.read())
                finally: conn.close()
            auth={'Authorization':'Bearer '+token}; user='a'*32
            p={'target_sha256':'c'*64,'ha_user_sha256':sha(user)}
            try:
                self.assertEqual(post(direct,'/api/v1/target-probe/begin',p,{})[0],401)
                self.assertEqual(post(direct,'/api/v1/target-probe/begin',p,auth)[0],403)
                ctx.enable_target_identity_probe=True
                status,resp=post(direct,'/api/v1/target-probe/begin',p,auth); self.assertEqual(status,200)
                c={'challenge':resp['challenge']}; headers={'X-Remote-User-Id':user,'X-Forwarded-For':SUPERVISOR_IP}
                self.assertEqual(post(direct,'/identity-proof',c,{**headers,**auth})[0],404)
                self.assertEqual(post(ingress,'/identity-proof',c,headers)[0],403)
                # Fixture only: simulate the real Supervisor network peer.
                with patch('hadc_companion.target_identity_probe.SUPERVISOR_IP','127.0.0.1'):
                    status,resp=post(ingress,'/identity-proof',c,headers); self.assertEqual(status,200)
                status,resp=post(direct,'/api/v1/target-probe/finish',{**c,'proof':resp['proof']},auth)
                self.assertEqual(status,200); self.assertFalse(resp['write_authorized'])
                ticket={'target_sha256':p['target_sha256'],'challenge_sha256':resp['challenge_sha256']}
                self.assertEqual(post(direct,'/api/v1/target-source-review',ticket,auth)[0],403)
                ctx.enable_local_source_review=True
                self.assertEqual(post(direct,'/api/v1/target-source-review',ticket,{})[0],401)
                status,review=post(direct,'/api/v1/target-source-review',ticket,auth)
                self.assertEqual(status,200); self.assertFalse(review['ai_export_authorized'])
                self.assertEqual(review['included_content_bytes'],0)
                self.assertEqual(post(direct,'/api/v1/target-source-review',ticket,auth)[0],409)
            finally:
                for s in (direct,ingress): s.shutdown(); s.server_close()
                for t in threads: t.join(2)
