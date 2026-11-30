import json
import os
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.exceptions import InvalidSignature
from hadc_companion.installation_anchor import InstallationAnchor, DIRECTORY, KEY, message, SCHEMA
from hadc_companion.target_identity_probe import TargetIdentityProbe, ProbeError, sha, SUPERVISOR_IP


class InstallationAnchorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.target, self.challenge, self.pin = 'a'*64, 'b'*64, 'c'*64

    def verify(self, attestation, target=None, challenge=None, pin=None):
        self.assertEqual(attestation['schema'], SCHEMA)
        public = attestation['public_key']
        signature = attestation['signature']
        key = ec.EllipticCurvePublicNumbers(int(public[:64],16),int(public[64:],16),ec.SECP256R1()).public_key()
        key.verify(utils.encode_dss_signature(int(signature[:64],16),int(signature[64:],16)),
                   message(target or self.target, challenge or self.challenge, pin or self.pin),ec.ECDSA(hashes.SHA256()))

    def test_persistence_restart_and_new_target(self):
        one = InstallationAnchor.open_or_initialize(self.root).attest(self.target,self.challenge,self.pin)
        two = InstallationAnchor.open_or_initialize(self.root).attest('d'*64,'e'*64,self.pin)
        self.verify(one)
        self.verify(two,'d'*64,'e'*64)
        self.assertEqual(one['public_key'],two['public_key'])
        key = self.root / DIRECTORY / KEY
        self.assertEqual(key.stat().st_mode & 0o777,0o600)
        self.assertNotIn('PRIVATE KEY',json.dumps(one))

    def test_tamper_target_challenge_and_pin(self):
        proof = InstallationAnchor.open_or_initialize(self.root).attest(self.target,self.challenge,self.pin)
        for args in ({'target':'d'*64},{'challenge':'d'*64},{'pin':'d'*64}):
            with self.assertRaises(InvalidSignature): self.verify(proof,**args)
        with self.assertRaises(ProbeError): message('A'*64,self.challenge,self.pin)

    def test_missing_corrupt_key_not_recreated(self):
        InstallationAnchor.open_or_initialize(self.root)
        key = self.root / DIRECTORY / KEY
        key.unlink()
        with self.assertRaises(OSError): InstallationAnchor.open_or_initialize(self.root)
        self.assertFalse(key.exists())
        key.write_bytes(b'broken'); key.chmod(0o600)
        with self.assertRaises(ValueError): InstallationAnchor.open_or_initialize(self.root)
        self.assertEqual(key.read_bytes(),b'broken')

    def test_symlink_hardlink_and_permissions(self):
        InstallationAnchor.open_or_initialize(self.root)
        key = self.root / DIRECTORY / KEY
        other = self.root / 'other'
        key.rename(other); key.symlink_to(other)
        with self.assertRaises(OSError): InstallationAnchor.open_or_initialize(self.root)
        key.unlink(); os.link(other,key)
        with self.assertRaises(ProbeError): InstallationAnchor.open_or_initialize(self.root)
        key.unlink(); other.rename(key); key.chmod(0o644)
        with self.assertRaises(ProbeError): InstallationAnchor.open_or_initialize(self.root)

    def test_symlink_directory_and_interrupted_creation(self):
        other = self.root / 'other'; other.mkdir(mode=0o700)
        path = self.root / DIRECTORY; path.symlink_to(other,target_is_directory=True)
        with self.assertRaises(OSError): InstallationAnchor.open_or_initialize(self.root)
        self.assertEqual(list(other.iterdir()),[])
        path.unlink(); path.mkdir(mode=0o700)
        with self.assertRaises(OSError): InstallationAnchor.open_or_initialize(self.root)
        self.assertFalse((path / KEY).exists())

    def test_independent_companion_and_certificate_rotation(self):
        one = InstallationAnchor.open_or_initialize(self.root).attest(self.target,self.challenge,self.pin)
        second = self.root / 'second'; second.mkdir()
        two = InstallationAnchor.open_or_initialize(second).attest(self.target,self.challenge,self.pin)
        self.assertNotEqual(one['public_key'],two['public_key'])
        rotated = InstallationAnchor.open_or_initialize(self.root).attest(self.target,self.challenge,'d'*64)
        self.assertEqual(one['public_key'],rotated['public_key'])
        self.verify(rotated,pin='d'*64)
        with self.assertRaises(InvalidSignature): self.verify(rotated)

    def test_probe_only_issues_attestation_after_ingress_and_consumes(self):
        anchor = InstallationAnchor.open_or_initialize(self.root)
        probe = TargetIdentityProbe(anchor=anchor,certificate_sha256=self.pin)
        user = 'e'*32; pairing = 'f'*64
        payload = {'target_sha256':self.target,'ha_user_sha256':sha(user)}
        c = probe.begin(payload,pairing)['challenge']
        with self.assertRaises(ProbeError): probe.finish({'challenge':c,'proof':'0'*64},pairing)
        c = probe.begin(payload,pairing)['challenge']
        with self.assertRaises(ProbeError): probe.ingress({'challenge':c},'127.0.0.1',user,pairing)
        proof = probe.ingress({'challenge':c},SUPERVISOR_IP,user,pairing)['proof']
        response = probe.finish({'challenge':c,'proof':proof},pairing)
        self.verify(response['installation_anchor'],challenge=sha(c))
        for field in ('write_authorized','rollback_authorized','configuration_mount_verified','backup_verified','automatic_retry_authorized'):
            self.assertIs(response[field],False)
        for secret in (c,proof,user,pairing): self.assertNotIn(secret,json.dumps(response))
        with self.assertRaises(ProbeError): probe.finish({'challenge':c,'proof':proof},pairing)

    def test_opt_out_keeps_existing_probe_contract(self):
        probe = TargetIdentityProbe()
        user='e'*32; pairing='f'*64
        c=probe.begin({'target_sha256':self.target,'ha_user_sha256':sha(user)},pairing)['challenge']
        p=probe.ingress({'challenge':c},SUPERVISOR_IP,user,pairing)['proof']
        self.assertNotIn('installation_anchor',probe.finish({'challenge':c,'proof':p},pairing))
        self.assertFalse((self.root / DIRECTORY).exists())
