"""Public app rejects unsupported operations at the production boundary."""
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from hadc_companion.file_bundle_review import validate_operations
from hadc_companion.file_candidate_review import CandidateError
from hadc_companion.isolated_broker import scope, scope_path
from hadc_companion.adapter_policy import modules

class PublicReleaseBoundaryTests(unittest.TestCase):
    def test_unknown_operation_is_denied_before_any_file_read(self):
        proposal={"files":[{"operation":"EDIT_TEMPLATE_SCALARS"},{"operation":"UNSUPPORTED_OPERATION"}]}
        with self.assertRaisesRegex(CandidateError,"FILE_BUNDLE_OPERATION_DENIED"):
            validate_operations(proposal)
        with patch("hadc_companion.isolated_broker.prepare") as prepare:
            with self.assertRaisesRegex(CandidateError,"FILE_BUNDLE_OPERATION_DENIED"):
                scope(Path("/not-accessed"),proposal,"a"*64)
            prepare.assert_not_called()
        validate_operations({"files":[{"operation":"EDIT_TEMPLATE_SCALARS"}]})

    def test_broker_os_scope_does_not_allow_pyscript(self):
        self.assertTrue(scope_path("hadc-managed/demo.yaml"))
        self.assertFalse(scope_path("pyscript/example.py"))
        self.assertFalse(scope_path("configuration.yaml"))
        profile=(Path(__file__).resolve().parents[1]/"apparmor.txt").read_text()
        self.assertNotIn("/homeassistant/pyscript/",profile)

    def test_only_scalar_revision_advertised_when_enrolled(self):
        ctx=SimpleNamespace(broker=True,backups=True,enable_file_checkpoint=True,
            enable_local_source_review=True,enable_source_content_review=True,
            enable_target_identity_probe=True,data_root=Path("/not-accessed"))
        with patch("hadc_companion.app.load_options",return_value={"file_writer_enrollment":"a"*64}):
            self.assertEqual(modules(ctx)["modules"]["files"]["operations"],["signed_scalar_revision"])

    def test_unknown_operation_is_denied_before_discovery(self):
        from hadc_companion.file_bundle_review import prepare
        with patch("hadc_companion.file_bundle_review.discover") as discover:
            with self.assertRaisesRegex(CandidateError,"FILE_BUNDLE_OPERATION_DENIED"):
                prepare(Path("/not-accessed"),{"schema":"hadc.file-change-proposal.v1","target_sha256":"a"*64,"source_graph_sha256":"b"*64,"files":[{"operation":"UNSUPPORTED_OPERATION"}]},"a"*64)
            discover.assert_not_called()

    def test_unknown_enrollment_is_not_inherited(self):
        import tempfile,json
        from hadc_companion.app import load_options
        from hadc_companion.broker_trust import enrollment
        from hadc_companion.file_candidate_review import digest
        with tempfile.TemporaryDirectory() as tmp:
            data=Path(tmp)
            (data/"options.json").write_text(json.dumps({"unknown_writer_enrollment":"a"*64}))
            self.assertEqual(load_options(data)["file_writer_enrollment"],"")
            parts=[c*64 for c in "abcd"]
            self.assertEqual(enrollment(*parts),digest(("HADC-FILE-ENROL-1\n"+"\n".join(parts)).encode()))
            self.assertNotEqual(enrollment(*parts),digest(("HADC-OTHER-ENROL-1\n"+"\n".join(parts)).encode()))
