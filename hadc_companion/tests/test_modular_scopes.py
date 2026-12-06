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
            fname = "template.yaml"
            entity = "input_number.new_local_rate"
            (root / "configuration.yaml").write_text("template: !include " + fname + "\n")
            source = root / fname
            old_value = "{{ states('" + entity + "') | float(0) * 2 }}"
            source.write_text('- sensor:\n  - unique_id: new_curve\n    state: "' + old_value + '"\n')
            original = source.read_bytes()
            identity = digest(("TEMPLATE\n" + fname).encode())
            edit = {"operation":"REPLACE_SCALAR", "node_path":[0,"sensor",0,"state"],
                    "old_scalar_sha256":digest(old_value.encode()), "new_template":"{{ states('" + entity + "') | float(0) * 3 }}"}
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

    def test_template_node_revision_scope_and_runtime_effects(self):
        import json
        from hadc_companion.file_candidate_review import _nodes
        from hadc_companion.yaml_node_review import raw_span
        from hadc_companion.file_bundle_review import prepare
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); path=root/'template.yaml'
            (root/'configuration.yaml').write_text('template: !include template.yaml\n')
            path.write_text('- sensor:\n  - unique_id: sample_curve\n    state: "{{ 2 }}"\n')
            before=path.read_bytes(); text=before.decode(); node=[0,'sensor',0]
            source=digest(b'TEMPLATE\ntemplate.yaml'); target='e'*64
            def proposal(value):
                return {'schema':'hadc.file-change-proposal.v1','target_sha256':target,'source_graph_sha256':graph_sha256(discover(root)),
                        'files':[{'operation':'REPLACE_YAML_NODES','source_id_sha256':source,'original_sha256':digest(before),
                            'edits':[{'operation':'REPLACE_NODE','node_path':node,'original_fragment_sha256':digest(raw_span(text,_nodes(text)[tuple(node)]).encode()),'replacement_json':json.dumps(value)}]}]}
            value={'unique_id':'sample_curve','state':'{{ 3 }}','icon':'mdi:flash'}
            p=proposal(value)
            result=adapter_policy.scoped_materializer(root,p,target,[source],[])
            self.assertTrue(result['in_local_scope']); self.assertFalse(result['write_authorized'])
            after=prepare(root,p,target).candidates[0].candidate_bytes
            self.assertEqual(adapter_policy.template_node_effects(before,after),[['sample_curve','n|2','n|3',{'icon':None},{'icon':'mdi:flash'}]])
            self.assertEqual(adapter_policy.template_node_effects(after,before),[['sample_curve','n|3','n|2',{'icon':'mdi:flash'},{'icon':None}]])
            with self.assertRaisesRegex(CandidateError,'NOT_ENROLLED'):
                adapter_policy.scoped_materializer(root,p,target,[],[])
            for change in ({'unique_id':'different'},{'availability':'{{ true }}'},{'state':"{{ states('sensor.test') | float(0) }}"},{'icon':'{{ 1 }}'},{'name':'Other'}):
                with self.subTest(change=change),self.assertRaises(CandidateError):
                    adapter_policy.scoped_materializer(root,proposal(value|change),target,[source],['sensor.test'])
            self.assertEqual(path.read_bytes(),before)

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
