import json
import os
import tempfile
import unittest
from pathlib import Path

from hadc_companion.source_graph_review import discover, read_file, ScopeError, DIR_FLAGS


class SourceGraphReviewTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, relative, value):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value, encoding="utf-8")
        return path

    def test_reachable_includes_and_candidate_only(self):
        self.write("configuration.yaml", "rest: !include prices.yaml\ntemplate: !include_dir_merge_list templates\n"
                   "homeassistant:\n  packages: !include_dir_named packages\n")
        self.write("prices.yaml", "- resource: https://example.invalid/PRIVATE_TOKEN\n  headers:\n    Authorization: !secret PRIVATE_SECRET_NAME\n")
        self.write("templates/prices.yaml", "- sensor:\n    - name: price\n      state: '{{ 1 }}'\n")
        self.write("packages/example.yaml", "template: !include ../private.yaml\n")
        self.write("pyscript/example.py", "x = 'PRIVATE_PYSCRIPT'\n")
        self.write("secrets.yaml", "PRIVATE_SECRET_VALUE: never-export\n")
        report = discover(self.root)
        body = json.dumps(report)
        self.assertNotIn("PRIVATE_", body)
        files = {f["path"]: f for f in report["files"]}
        self.assertIn("prices.yaml", files)
        self.assertIn("REST", files["prices.yaml"]["scopes"])
        self.assertIn("TEMPLATE", files["templates/prices.yaml"]["scopes"])
        self.assertIn("pyscript/example.py", files)
        self.assertEqual(files["pyscript/example.py"]["syntax"], "PYTHON_AST_OK_NOT_PYSCRIPT_LOADED")
        self.assertNotIn("secrets.yaml", files)
        self.assertIn("INCLUDE_PATH_POLICY_DENIED", {i["code"] for i in report["issues"]})
        self.assertFalse(report["effective_ha_source_ownership_verified"])
        self.assertFalse(report["write_authorized"])

    def test_cycles_duplicate_keys_and_syntax_errors(self):
        self.write("configuration.yaml", "rest: !include nested.yaml\nrest: !include nested.yaml\n")
        self.write("nested.yaml", "!include configuration.yaml\n")
        self.write("pyscript/broken.py", "    broken = 'PRIVATE_TEXT'\n")
        report = discover(self.root)
        codes = {i["code"] for i in report["issues"]}
        self.assertTrue({"AMBIGUOUS_KEY_OR_MERGE", "INCLUDE_CYCLE", "PYTHON_AST_FAILED"}.issubset(codes))
        self.assertNotIn("PRIVATE_TEXT", json.dumps(report))

    def test_symlink_hardlink_and_secret_denied(self):
        self.write("configuration.yaml", "rest: !include linked.yaml\ntemplate: !include hard.yaml\n"
                   "sensor: !include secrets.yaml\n")
        target = self.write("target.yaml", "PRIVATE_TARGET: 123\n")
        os.symlink(target, self.root / "linked.yaml")
        os.link(target, self.root / "hard.yaml")
        self.write("secrets.yaml", "PRIVATE_SECRET: x\n")
        report = discover(self.root)
        self.assertEqual([f["path"] for f in report["files"]], ["configuration.yaml"])
        self.assertNotIn("PRIVATE_", json.dumps(report))
        fd = os.open(self.root, DIR_FLAGS)
        try:
            with self.assertRaises(ScopeError):
                read_file(fd, "secrets.yaml")
        finally:
            os.close(fd)

    def test_no_yaml_constructors_or_python_execution(self):
        marker = self.root / "unexpected"
        self.write("configuration.yaml", f"rest: !!python/object/apply:os.system ['touch {marker}']\n")
        self.write("pyscript/a.py", "raise RuntimeError('must not execute')\n")
        report = discover(self.root)
        self.assertFalse(marker.exists())
        self.assertIn("UNSUPPORTED_YAML_TAG", {i["code"] for i in report["issues"]})
        self.assertFalse(report["raw_source_exported"])


if __name__ == "__main__":
    unittest.main()
