"""Component boundaries, identity migration and kernel-protected local files."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os
import tempfile
import unittest
from types import SimpleNamespace

import yaml
from hadc_companion import adapter_policy
from hadc_companion.file_candidate_review import CandidateError, digest
from hadc_companion.source_content_review import graph_sha256
from hadc_companion.source_graph_review import discover
from hadc_companion.tls import ensure_tls_material


class ModularScopeTests(unittest.TestCase):
    def test_concurrent_pairing_identity_creation_and_upgrade(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with ThreadPoolExecutor(4) as pool:
                runs = list(pool.map(ensure_tls_material, [root] * 8))
            cert, key, pin = runs[0]
            self.assertTrue(all(r == runs[0] for r in runs))
            original = (cert.read_bytes(), key.read_bytes())
            self.assertEqual(ensure_tls_material(root)[2], pin)
            self.assertEqual(original, (cert.read_bytes(), key.read_bytes()))
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)
            key.unlink()
            with self.assertRaisesRegex(RuntimeError, "IDENTITY_INCOMPLETE"):
                ensure_tls_material(root)
            self.assertEqual(cert.read_bytes(), original[0])
            self.assertFalse(key.exists())

    def test_identity_with_a_second_hardlink_is_never_loaded(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _, key, _ = ensure_tls_material(root)
            os.link(key, root / "duplicate")
            with self.assertRaisesRegex(RuntimeError, "IDENTITY_FILE_INVALID"):
                ensure_tls_material(root)

    def test_generic_modules_ignore_package_data_and_use_local_options(self):
        ctx = SimpleNamespace(backups=lambda: True, enable_file_checkpoint=False,
                              enable_local_source_review=False, enable_source_content_review=True,
                              enable_target_identity_probe=True)
        manifest = adapter_policy.modules(ctx)
        self.assertFalse(manifest["package_data_is_authority"])
        self.assertFalse(manifest["modules"]["sources"]["available"])
        ctx.enable_local_source_review = True
        ctx.enable_file_checkpoint = True
        enabled = adapter_policy.modules(ctx)["modules"]
        self.assertTrue(enabled["checkpoint"]["available"])
        self.assertTrue(enabled["sources"]["available"])
        self.assertFalse(enabled["files"]["available"])

    def test_new_template_requires_exact_external_dependency_and_local_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fname = "forecast_unrelated.yaml"
            entity = "input_number.new_local_rate"
            (root / "configuration.yaml").write_text("template: !include " + fname + "\n")
            source = root / fname
            source.write_text('- sensor:\n  - unique_id: new_curve\n    state: "{{ 2 }}"\n')
            original = source.read_bytes()
            identity = digest(("TEMPLATE\n" + fname).encode())
            edit = {"operation":"REPLACE_SCALAR", "node_path":[0,"sensor",0,"state"],
                    "old_scalar_sha256":digest(b"{{ 2 }}"), "new_template":"{{ states('" + entity + "') | float(0) * 3 }}"}
            target = "e" * 64
            proposal = {"schema":"hadc.file-change-proposal.v1","target_sha256":target,
                        "source_graph_sha256":graph_sha256(discover(root)),
                        "files":[{"operation":"EDIT_TEMPLATE_SCALARS","source_id_sha256":identity,
                                  "original_sha256":digest(original),"edits":[edit]}]}
            review = adapter_policy.assess(root, proposal, target, observed_entities=None)
            self.assertFalse(review["in_local_scope"] or review["write_authorized"])
            self.assertEqual(review["files"][0]["dependencies"], [entity])
            for ids, entities, reason in [([identity], None, "DEPENDENCY"), ([identity], (), "DEPENDENCY"),
                                           (["a"*64], (entity,), "NOT_ENROLLED")]:
                with self.assertRaisesRegex(CandidateError, reason):
                    adapter_policy.scoped_materializer(root, proposal, target, ids, entities)
            result = adapter_policy.scoped_materializer(root, proposal, target, [identity], [entity])
            self.assertTrue(result["in_local_scope"])
            self.assertFalse(result["write_authorized"])
            self.assertEqual(source.read_bytes(), original)

    def test_general_entrypoints_restrict_writes_to_local_enrollment_and_one_app(self):
        pkg = Path(adapter_policy.__file__).parent
        cfg = yaml.safe_load((pkg.parent / "config.yaml").read_text())
        self.assertEqual(cfg["slug"], "hadc_companion")
        self.assertEqual(cfg["map"], [{"type":"homeassistant_config","read_only":False,"path":"/homeassistant"}])
        self.assertEqual(cfg["hassio_role"], "backup")
        self.assertTrue(cfg["apparmor"])
        self.assertNotIn("privileged", cfg)
        self.assertEqual(cfg["options"]["file_writer_enrollment"], "")
        self.assertEqual(cfg["options"]["approved_source_ids"], [])
        self.assertFalse(cfg["options"]["enable_file_checkpoint"])
        self.assertEqual([p.parent.name for p in pkg.parent.parent.glob("*/config.yaml")], ["hadc_companion"])
