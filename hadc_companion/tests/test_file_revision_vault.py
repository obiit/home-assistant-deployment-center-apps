import json
from contextlib import closing
import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from hadc_companion.file_candidate_review import SourceBinding,TemplateEdit,digest,materialize_yaml
from hadc_companion.file_revision_vault import FileRevisionVault,VaultError,source_id,canonical_plan,PREFIX

class FileRevisionVaultTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.root=Path(self.temp.name)
        self.cfg=self.root/'config'; self.cfg.mkdir()
        self.original=b'- resource: https://example.invalid/PRIVATE_TOKEN\n  sensor:\n    - unique_id: raw\n      value_template: "{{ 1 }}"\n'
        (self.cfg/'rest.yaml').write_bytes(self.original)
        self.candidate=materialize_yaml(self.cfg,SourceBinding('rest.yaml',digest(self.original),'REST'),
                (TemplateEdit((0,'sensor',0,'value_template'),digest(b'{{ 1 }}'),'{{ 2 }}'),))
        self.key=ec.generate_private_key(ec.SECP256R1())
        self.public=self.key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        self.vault=FileRevisionVault(self.root/'vault')
        self.plan={'schema':'hadc.file-revision-plan.v1','target_sha256':'a'*64,'source_id_sha256':source_id(self.candidate),
          'original_sha256':digest(self.original),'candidate_sha256':digest(self.candidate.candidate_bytes),
          'parent_revision_sha256':'b'*64,'checkpoint_id':'cp-fixture','checkpoint_sha256':'c'*64,
          'nonce':'d'*32,'expires_unix':int(time.time())+120,'key_sha256':digest(self.public)}

    def tearDown(self): self.temp.cleanup()

    def sign(self,plan):
        r,s=decode_dss_signature(self.key.sign(PREFIX+canonical_plan(plan),ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32,'big')+s.to_bytes(32,'big')

    def reserve(self,plan=None,signature=None,vault=None,target='a'*64):
        plan=self.plan if plan is None else plan
        return (vault or self.vault).reserve(self.cfg,self.candidate,plan,signature or self.sign(plan),self.public,
            target,'b'*64,'cp-fixture','c'*64)

    def test_durable_nonce_preimage_and_no_write(self):
        result=self.reserve()
        self.assertFalse(result['write_authorized']); self.assertFalse(result['full_backup_verified_by_vault'])
        self.assertNotIn('PRIVATE_TOKEN',json.dumps(result)); self.assertEqual((self.cfg/'rest.yaml').read_bytes(),self.original)
        restarted=FileRevisionVault(self.root/'vault')
        with self.assertRaisesRegex(VaultError,'ALREADY_RESERVED'): self.reserve(vault=restarted)
        self.assertEqual(restarted.read_preimage(result['plan_sha256'],self.public,'a'*64,source_id(self.candidate)),self.original)
        with self.assertRaisesRegex(VaultError,'INTEGRITY_FAILED'):
            restarted.read_preimage(result['plan_sha256'],self.public,'e'*64,source_id(self.candidate))

    def test_wrong_target_backup_candidate_and_expiry_rejected(self):
        with self.assertRaisesRegex(VaultError,'BINDING_MISMATCH'): self.reserve(target='e'*64)
        for k,v in [('checkpoint_sha256','e'*64),('candidate_sha256','e'*64),('parent_revision_sha256','e'*64)]:
            with self.assertRaisesRegex(VaultError,'BINDING_MISMATCH'): self.reserve({**self.plan,k:v})
        with self.assertRaisesRegex(VaultError,'EXPIRED'): self.reserve({**self.plan,'expires_unix':int(time.time())-1})
        self.assertEqual((self.cfg/'rest.yaml').read_bytes(),self.original)

    def test_signature_and_stored_preimage_tamper_rejected(self):
        signature=self.sign(self.plan)
        with self.assertRaisesRegex(VaultError,'SIGNATURE_INVALID'):
            self.reserve({**self.plan,'nonce':'e'*32},signature)
        result=self.reserve()
        with closing(sqlite3.connect(self.vault.path)) as db:
            with db:
                db.execute('UPDATE reservations SET preimage=?',(b'tampered',))
        with self.assertRaisesRegex(VaultError,'INTEGRITY_FAILED'):
            self.vault.read_preimage(result['plan_sha256'],self.public,'a'*64,source_id(self.candidate))

    def test_unsafe_vault_mode(self):
        self.vault.root.chmod(0o755)
        with self.assertRaisesRegex(VaultError,'DIRECTORY_UNSAFE'): FileRevisionVault(self.vault.root)
