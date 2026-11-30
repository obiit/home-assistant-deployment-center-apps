"""Opt-in, Companion-local continuity key. Never a HA mutation credential.

The key identifies this Companion data lineage, not hardware or all of Core.
It must be pinned during a trusted dual-channel observation. A restored clone
with the same key cannot be distinguished cryptographically by this protocol.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from .target_identity_probe import HEX, ProbeError

SCHEMA = 'hadc.installation-anchor.v1'
DIRECTORY = 'installation-identity'
KEY = 'anchor.pem'


def message(target: str, challenge: str, pin: str) -> bytes:
    if any(type(x) is not str or not HEX.fullmatch(x) for x in (target, challenge, pin)):
        raise ProbeError('INSTALLATION_ANCHOR_FIELDS_INVALID')
    return ('\n'.join((SCHEMA, target, challenge, pin)) + '\n').encode('ascii')


class InstallationAnchor:
    def __init__(self, key):
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
            raise ProbeError('INSTALLATION_ANCHOR_KEY_INVALID')
        self._key = key

    @classmethod
    def open_or_initialize(cls, data_root: Path):
        """Called only at local opt-in startup; never by a remote request.

        Directory creation marks the attempt before key creation. Interrupted,
        damaged or missing keys inside an existing directory never regenerate.
        Loss of the entire directory/data cannot be detected locally; a new
        key will not match a desktop's previously pinned anchor.
        """
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        root = os.open(data_root, flags)
        try:
            created = False
            try:
                os.mkdir(DIRECTORY, mode=0o700, dir_fd=root)
                created = True
                os.fsync(root)
            except FileExistsError:
                pass
            directory = os.open(DIRECTORY, flags, dir_fd=root)
            try:
                meta = os.fstat(directory)
                if meta.st_uid != os.geteuid() or stat.S_IMODE(meta.st_mode) != 0o700:
                    raise ProbeError('INSTALLATION_ANCHOR_DIRECTORY_INVALID')
                if created:
                    key = ec.generate_private_key(ec.SECP256R1())
                    raw = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption())
                    fd = os.open(KEY, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                 0o600, dir_fd=directory)
                    with os.fdopen(fd, 'wb') as stream:
                        stream.write(raw)
                        stream.flush()
                        os.fsync(stream.fileno())
                    os.fsync(directory)
                fd = os.open(KEY, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
                with os.fdopen(fd, 'rb') as stream:
                    meta = os.fstat(stream.fileno())
                    if (not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or
                            meta.st_uid != os.geteuid() or stat.S_IMODE(meta.st_mode) != 0o600 or
                            not 1 <= meta.st_size <= 4096):
                        raise ProbeError('INSTALLATION_ANCHOR_KEY_INVALID')
                    raw = stream.read(4097)
                    if len(raw) != meta.st_size:
                        raise ProbeError('INSTALLATION_ANCHOR_KEY_INVALID')
                return cls(serialization.load_pem_private_key(raw, password=None))
            finally:
                os.close(directory)
        finally:
            os.close(root)

    def attest(self, target: str, challenge: str, pin: str) -> dict:
        public = self._key.public_key().public_numbers()
        der = self._key.sign(message(target, challenge, pin), ec.ECDSA(hashes.SHA256()))
        r, s = utils.decode_dss_signature(der)
        return {'schema': SCHEMA, 'public_key': f'{public.x:064x}{public.y:064x}',
                'signature': f'{r:064x}{s:064x}'}
