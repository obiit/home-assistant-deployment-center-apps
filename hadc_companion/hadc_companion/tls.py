"""Keep paired identities stable across updates. Create a key privately on first start."""
from __future__ import annotations

import fcntl
import hashlib
import ipaddress
import os
import ssl
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

def _write_new(path, data, mode):
    fd=os.open(path,os.O_WRONLY|os.O_NOFOLLOW|os.O_CREAT|os.O_EXCL,mode)
    with os.fdopen(fd,"wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())

def ensure_tls_material(data_root: Path) -> tuple[Path,Path,str]:
    folder=data_root/"tls"
    folder.mkdir(parents=True,exist_ok=True,mode=0o700)
    if not stat.S_ISDIR(folder.lstat().st_mode):
        raise RuntimeError("TLS_DIRECTORY_INVALID")
    cert,key=folder/"cert.pem",folder/"key.pem"
    with os.fdopen(os.open(folder/".identity.lock",os.O_NOFOLLOW|os.O_CREAT|os.O_RDWR,0o600),"rb+") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if cert.exists()!=key.exists():
            raise RuntimeError("TLS_IDENTITY_INCOMPLETE_RESTORE_EXISTING_PAIR")
        if not cert.exists():
            private=rsa.generate_private_key(public_exponent=65537,key_size=2048)
            name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"HADC Companion")])
            now=datetime.now(timezone.utc)
            certificate=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(private.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(days=3650))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("hadc-companion"),x509.DNSName("homeassistant.local"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),critical=False).sign(private,hashes.SHA256()))
            _write_new(key,private.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()),0o600)
            _write_new(cert,certificate.public_bytes(serialization.Encoding.PEM),0o644)
            parent=os.open(folder,os.O_DIRECTORY|os.O_RDONLY)
            try: os.fsync(parent)
            finally: os.close(parent)
        if any(not stat.S_ISREG(p.lstat().st_mode) or p.lstat().st_nlink!=1 for p in (key,cert)):
            raise RuntimeError("TLS_IDENTITY_FILE_INVALID")
        key.chmod(0o600)
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert,key)
        return cert,key,certificate_sha256(cert)

def certificate_sha256(cert_path:Path)->str:
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert_path.read_text(encoding="ascii"))).hexdigest()
