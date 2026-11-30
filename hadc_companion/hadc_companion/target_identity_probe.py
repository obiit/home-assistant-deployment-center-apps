"""Experimental dual-channel HA/Companion correlation, never write authority.

A paired TLS client starts a short-lived challenge. Only the independent
Supervisor ingress listener can release its proof, for the matching HA user.
The original paired TLS client must finish the challenge. A new pairing or
process restart invalidates pending challenges. No credentials or proof bytes
are persisted or logged. Trusts the actual Supervisor source address and the
trusted installed image, not supplied proxy headers on the direct API.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HEX = re.compile(r'[0-9a-f]{64}\Z')
USER_ID = re.compile(r'[0-9a-f]{32}\Z')
TTL_SECONDS = 45
SUPERVISOR_IP = '172.30.32.2'

class ProbeError(Exception):
    pass


def sha(value: str) -> str:
    return hashlib.sha256(value.encode('ascii')).hexdigest()


def fields(payload, keys):
    if type(payload) is not dict or set(payload) != set(keys) or any(
        type(v) is not str or not HEX.fullmatch(v) for v in payload.values()):
        raise ProbeError('PROBE_SCHEMA_INVALID')


class TargetIdentityProbe:
    def __init__(self, clock=time.monotonic, *, anchor=None, certificate_sha256=None):
        self._clock = clock
        self._lock = threading.Lock()
        self._pending = None
        self._review_ticket = None
        self._anchor = anchor
        self._certificate_sha256 = certificate_sha256

    def begin(self, payload, pairing_hash):
        fields(payload, ('target_sha256','ha_user_sha256'))
        if type(pairing_hash) is not str or not HEX.fullmatch(pairing_hash):
            raise ProbeError('PAIRING_REQUIRED')
        with self._lock:
            if self._pending and self._clock() < self._pending['expires']:
                raise ProbeError('PROBE_BUSY')
            self._review_ticket = None
            challenge = secrets.token_hex(32)
            self._pending = dict(payload, pairing=pairing_hash, challenge=challenge,
                expires=self._clock()+TTL_SECONDS, proof=None)
            return {'schema':'hadc.target-probe-challenge.v1','challenge':challenge,
                    'expires_in_seconds':TTL_SECONDS,'write_authorized':False}

    def _active(self, challenge, pairing_hash):
        p = self._pending
        if not p or self._clock() >= p['expires']:
            self._pending = None
            raise ProbeError('PROBE_EXPIRED_OR_MISSING')
        if pairing_hash != p['pairing']:
            self._pending = None
            raise ProbeError('PAIRING_CHANGED')
        if not hmac.compare_digest(challenge,p['challenge']):
            raise ProbeError('PROBE_CHALLENGE_MISMATCH')
        return p

    def ingress(self, payload, source_ip, user_id, pairing_hash):
        # Do not trust X-Forwarded-For. User header is only accepted on the
        # dedicated internal listener from the actual Supervisor peer.
        if source_ip != SUPERVISOR_IP:
            raise ProbeError('SUPERVISOR_PEER_REQUIRED')
        if type(user_id) is not str or not USER_ID.fullmatch(user_id):
            raise ProbeError('INGRESS_USER_REQUIRED')
        fields(payload, ('challenge',))
        with self._lock:
            p = self._active(payload['challenge'],pairing_hash)
            if not hmac.compare_digest(sha(user_id),p['ha_user_sha256']):
                raise ProbeError('INGRESS_USER_MISMATCH')
            if p['proof'] is not None:
                raise ProbeError('INGRESS_PROOF_ALREADY_ISSUED')
            proof = secrets.token_hex(32)
            p['proof'] = sha(proof)
            return {'schema':'hadc.target-probe-ingress.v1','proof':proof,
                    'write_authorized':False}

    def finish(self, payload, pairing_hash):
        fields(payload, ('challenge','proof'))
        with self._lock:
            p = self._active(payload['challenge'],pairing_hash)
            # Any finish attempt consumes this challenge. No automatic retry.
            self._pending = None
            if p['proof'] is None or not hmac.compare_digest(sha(payload['proof']),p['proof']):
                raise ProbeError('INGRESS_PROOF_INVALID')
            result = {'schema':'hadc.target-probe-result.v1',
                    'status':'INGRESS_CHANNEL_CORRELATED_READ_ONLY',
                    'target_sha256':p['target_sha256'],
                    'challenge_sha256':sha(p['challenge']),
                    'configuration_mount_verified':False,'backup_verified':False,
                    'write_authorized':False,'rollback_authorized':False,
                    'automatic_retry_authorized':False}
            if self._anchor is not None:
                result['installation_anchor'] = self._anchor.attest(
                    p['target_sha256'], sha(p['challenge']), self._certificate_sha256)
            self._review_ticket = {'target_sha256':p['target_sha256'],
                'challenge_sha256':sha(p['challenge']),'pairing':pairing_hash,'expires':self._clock()+60}
            return result


    def take_read_review(self, payload, pairing_hash):
        fields(payload, ('target_sha256','challenge_sha256'))
        with self._lock:
            p=self._review_ticket
            self._review_ticket=None
            if (not p or self._clock()>=p['expires'] or pairing_hash!=p['pairing'] or
                    any(not hmac.compare_digest(payload[k],p[k]) for k in payload)):
                raise ProbeError('SOURCE_REVIEW_TICKET_INVALID_OR_EXPIRED')
            return True


class IngressProbeServer(ThreadingHTTPServer):
    daemon_threads = True
    def __init__(self, address, context):
        super().__init__(address, IngressProbeHandler)
        self.context = context


class IngressProbeHandler(BaseHTTPRequestHandler):
    # Separate listener, not exposed as a host port. No route to configuration,
    # pairing, scanning or general HA API. No access logs or raw exceptions.
    def log_message(self,*args):
        pass

    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def reply(self,status,payload):
        data=json.dumps(payload,separators=(',',':')).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(data)))
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Connection','close')
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        ctx=self.server.context
        if self.client_address[0] != SUPERVISOR_IP:
            self.reply(403,{'error':{'code':'SUPERVISOR_PEER_REQUIRED'}}); return
        if self.path != '/identity-proof' or not ctx.enable_target_identity_probe:
            self.reply(404,{'error':{'code':'NOT_FOUND'}}); return
        try:
            if self.headers.get('Transfer-Encoding') is not None or len(self.headers.get_all('Content-Length',[])) != 1:
                raise ProbeError('PROBE_BODY_INVALID')
            length=int(self.headers['Content-Length'])
            if not 1 <= length <= 1024:
                raise ProbeError('PROBE_BODY_INVALID')
            users=self.headers.get_all('X-Remote-User-Id',[])
            if len(users) != 1:
                raise ProbeError('INGRESS_USER_REQUIRED')
            payload=json.loads(self.rfile.read(length).decode('utf-8'))
            result=ctx.target_probe.ingress(payload,self.client_address[0],users[0],ctx.state.state.get('api_token_sha256'))
            result['certificate_sha256'] = ctx.certificate_sha256
        except ProbeError as exc:
            self.reply(403,{'error':{'code':str(exc)}}); return
        except (ValueError,UnicodeError,TimeoutError):
            self.reply(400,{'error':{'code':'PROBE_BODY_INVALID'}}); return
        self.reply(200,result)

    def do_GET(self):
        self.reply(404,{'error':{'code':'NOT_FOUND'}})
