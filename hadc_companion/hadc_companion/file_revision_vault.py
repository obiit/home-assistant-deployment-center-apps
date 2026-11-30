"""Local signed preimage/plan reservation for a future Companion writer.

This module *cannot* authorize a Home Assistant write. No HA filesystem mutation,
network handler, reload, or trust enrollment. A caller must already have a
locally trusted key, exact candidate and an independently checked HA identity /
backup; this module verifies only cryptographic binding to their identifiers.
A reserved nonce is consumed even if later execution never occurs. Never retry
an unknown operation. Recovery is local read-only preimage inspection.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from .file_candidate_review import Candidate, digest, _read, HEX

PREFIX = b'HADC-FILE-REVISION-PREPARATION-V1\n'
PLAN_KEYS = {'schema','target_sha256','source_id_sha256','original_sha256','candidate_sha256',
             'parent_revision_sha256','checkpoint_id','checkpoint_sha256','nonce','expires_unix','key_sha256'}
CHECKPOINT = re.compile(r'cp-[A-Za-z0-9-]{1,80}\Z')
NONCE = re.compile(r'[0-9a-f]{32}\Z')
MAX_TTL = 300

class VaultError(Exception):
    pass


def canonical_plan(plan: dict) -> bytes:
    if type(plan) is not dict or set(plan) != PLAN_KEYS or plan['schema'] != 'hadc.file-revision-plan.v1':
        raise VaultError('PLAN_SCHEMA_INVALID')
    for name in ('target_sha256','source_id_sha256','original_sha256','candidate_sha256',
                 'parent_revision_sha256','checkpoint_sha256','key_sha256'):
        if type(plan[name]) is not str or not HEX.fullmatch(plan[name]):
            raise VaultError('PLAN_HASH_INVALID')
    if (type(plan['checkpoint_id']) is not str or not CHECKPOINT.fullmatch(plan['checkpoint_id']) or
        type(plan['nonce']) is not str or not NONCE.fullmatch(plan['nonce']) or
        type(plan['expires_unix']) is not int or plan['expires_unix'] < 0):
        raise VaultError('PLAN_FIELD_INVALID')
    return json.dumps(plan, sort_keys=True, separators=(',',':'), ensure_ascii=True).encode('ascii')


def source_id(candidate: Candidate) -> str:
    # Local path stays out of plan and support report. Scope is bound as well.
    return digest((candidate.binding.scope+'\n'+candidate.binding.relative_path).encode('utf-8'))


def verify_plan(plan, signature, trusted_spki_der):
    payload = canonical_plan(plan)
    if not isinstance(trusted_spki_der, bytes) or not isinstance(signature, bytes) or len(signature) != 64:
        raise VaultError('SIGNATURE_FORMAT_INVALID')
    if digest(trusted_spki_der) != plan['key_sha256']:
        raise VaultError('SIGNING_KEY_MISMATCH')
    try:
        key = serialization.load_der_public_key(trusted_spki_der)
        if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
            raise VaultError('SIGNING_KEY_NOT_P256')
        der = encode_dss_signature(int.from_bytes(signature[:32],'big'),int.from_bytes(signature[32:],'big'))
        key.verify(der, PREFIX+payload, ec.ECDSA(hashes.SHA256()))
    except (ValueError, TypeError, InvalidSignature):
        raise VaultError('SIGNATURE_INVALID') from None
    return payload


class FileRevisionVault:
    def __init__(self, private_root: Path):
        # Dedicated, local owner-only directory; parent directory must be
        # protected by the Companion deployment. Not a defense against root.
        self.root = private_root
        self.root.mkdir(mode=0o700, parents=False, exist_ok=True)
        info = self.root.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise VaultError('VAULT_DIRECTORY_UNSAFE')
        self.path = self.root/'file-revisions.sqlite3'
        try:
            fd = os.open(self.path, os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW, 0o600)
            os.close(fd)
        except FileExistsError:
            pass
        self._check_file()
        with self._db() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS reservations(
              nonce TEXT PRIMARY KEY, plan_hash TEXT UNIQUE NOT NULL,
              plan BLOB NOT NULL, signature BLOB NOT NULL,
              preimage BLOB NOT NULL, captured_unix INTEGER NOT NULL)''')

    def _check_file(self):
        info = self.path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
                or info.st_mode & 0o077):
            raise VaultError('VAULT_FILE_UNSAFE')

    def _db(self):
        self._check_file()
        db=sqlite3.connect(self.path, timeout=5, isolation_level='IMMEDIATE', factory=_ClosingConnection)
        db.execute('PRAGMA journal_mode=DELETE')
        db.execute('PRAGMA synchronous=FULL')
        db.execute('PRAGMA secure_delete=ON')
        return db

    def reserve(self, config_root: Path, candidate: Candidate, plan: dict, signature: bytes,
                trusted_spki_der: bytes, expected_target: str, expected_parent: str,
                expected_checkpoint_id: str, expected_checkpoint_sha256: str):
        payload = verify_plan(plan,signature,trusted_spki_der)
        now = int(time.time())
        if not now < plan['expires_unix'] <= now + MAX_TTL:
            raise VaultError('PLAN_EXPIRED_OR_TOO_FAR')
        expected = {'target_sha256':expected_target,'parent_revision_sha256':expected_parent,
                    'checkpoint_id':expected_checkpoint_id,'checkpoint_sha256':expected_checkpoint_sha256,
                    'source_id_sha256':source_id(candidate),'original_sha256':candidate.binding.original_sha256,
                    'candidate_sha256':digest(candidate.candidate_bytes)}
        if any(plan[k] != value for k,value in expected.items()):
            raise VaultError('PLAN_BINDING_MISMATCH')
        original = _read(config_root,candidate.binding)
        if digest(original) != plan['original_sha256'] or original == candidate.candidate_bytes:
            raise VaultError('PREIMAGE_MISMATCH_OR_NO_CHANGE')
        plan_hash=digest(PREFIX+payload)
        # SQLite unique nonce and hash survive process restart; FULL synchronous
        # commit is completed before reporting the reservation. No HA write.
        try:
            with self._db() as db:
                db.execute('INSERT INTO reservations VALUES(?,?,?,?,?,?)',
                    (plan['nonce'],plan_hash,payload,signature,original,now))
        except sqlite3.IntegrityError:
            raise VaultError('PLAN_OR_NONCE_ALREADY_RESERVED') from None
        return {'schema':'hadc.file-revision-reservation.v1','status':'RESERVED_LOCAL_PREIMAGE_ONLY',
                'plan_sha256':plan_hash,'original_sha256':plan['original_sha256'],
                'candidate_sha256':plan['candidate_sha256'],'checkpoint_id':plan['checkpoint_id'],
                'captured_unix':now,'signature_verified':True,'full_backup_verified_by_vault':False,
                'target_identity_verified_by_vault':False,'write_authorized':False,'rollback_authorized':False,
                'automatic_retry_authorized':False}

    def read_preimage(self, plan_hash: str, trusted_spki_der: bytes, expected_target: str,
                      expected_source_id: str) -> bytes:
        if not HEX.fullmatch(plan_hash):
            raise VaultError('PLAN_HASH_INVALID')
        with self._db() as db:
            row=db.execute('SELECT plan,signature,preimage FROM reservations WHERE plan_hash=?',(plan_hash,)).fetchone()
        if row is None:
            raise VaultError('PREIMAGE_NOT_FOUND')
        payload,signature,original=row
        try:
            plan=json.loads(payload)
        except (ValueError,UnicodeError):
            raise VaultError('JOURNAL_INVALID') from None
        canonical=verify_plan(plan,signature,trusted_spki_der)
        if (payload != canonical or digest(PREFIX+canonical) != plan_hash or
            plan['target_sha256'] != expected_target or plan['source_id_sha256'] != expected_source_id or
            digest(original) != plan['original_sha256']):
            raise VaultError('PREIMAGE_BINDING_OR_INTEGRITY_FAILED')
        # This does not prove a write was performed, or permit an actual rollback.
        return original

class _ClosingConnection(sqlite3.Connection):
    def __exit__(self, *args):
        try:
            return super().__exit__(*args)
        finally:
            self.close()
