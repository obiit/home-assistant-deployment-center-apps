"""Regression tests for the publication gate, with disposable synthetic files."""
from pathlib import Path
import hashlib
import json
import shutil
import tempfile
import unittest
from publication_guard import check, ROOT, MANIFEST

class PublicationGateTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)/'repo'
        shutil.copytree(ROOT,self.root,ignore=shutil.ignore_patterns('.git','__pycache__'))
    def test_exact_reviewed_tree(self):
        self.assertGreater(check(self.root),0)
    def test_add_change_delete_and_symlink(self):
        p=self.root/'hadc_companion/extra.py'
        p.write_text('x=1\n')
        with self.assertRaises(ValueError):check(self.root)
        p.unlink()
        p=self.root/'README.md';before=p.read_bytes()
        p.write_bytes(before+b'\n')
        with self.assertRaises(ValueError):check(self.root)
        p.unlink()
        with self.assertRaises(ValueError):check(self.root)
        p.write_bytes(before)
        p=self.root/'hadc_companion/link.py';p.symlink_to('README.md')
        with self.assertRaises(ValueError):check(self.root)
        p.unlink()
        self.assertGreater(check(self.root),0)
    def test_secret_denied_even_with_matching_review_hash(self):
        p=self.root/'hadc_companion/synthetic.py'
        p.write_text('-----BEGIN '+'PRIVATE KEY-----\n')
        manifest=self.root/MANIFEST
        m=json.loads(manifest.read_text());m['files'][p.relative_to(self.root).as_posix()]=hashlib.sha256(p.read_bytes()).hexdigest()
        manifest.write_text(json.dumps(m))
        with self.assertRaisesRegex(ValueError,'Potential sensitive content'):check(self.root)
    def test_forbidden_file_name(self):
        (self.root/'hadc_companion/secrets.yaml').write_text('example: fake\n')
        with self.assertRaisesRegex(ValueError,'Forbidden file'):check(self.root)

    def test_unapproved_production_file_blocked_even_if_manifest_rehashed(self):
        p=self.root/'hadc_companion/hadc_companion/unexpected_module.py'
        p.write_text('x=1\n')
        manifest=self.root/MANIFEST
        m=json.loads(manifest.read_text());m['files'][p.relative_to(self.root).as_posix()]=hashlib.sha256(p.read_bytes()).hexdigest()
        manifest.write_text(json.dumps(m))
        with self.assertRaisesRegex(ValueError,'Unapproved production source'):check(self.root)

if __name__=='__main__':unittest.main()
