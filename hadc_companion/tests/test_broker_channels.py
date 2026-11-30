import io
import socket
import threading
import unittest
from unittest.mock import Mock
from hadc_companion.broker_backup import ReaderBackups, serve
from hadc_companion.file_candidate_review import CandidateError
from hadc_companion.isolated_broker import Channel, recv, send
from hadc_companion.scalar_writer import expression

class BrokerChannelTests(unittest.TestCase):
    def test_unprivileged_reader_gets_only_typed_results_and_an_archive_stream(self):
        reader,worker=socket.socketpair()
        self.addCleanup(reader.close);self.addCleanup(worker.close)
        api=Mock()
        archive=io.BytesIO(b"disposable test archive");archive.headers={"Content-Length":"23"}
        api.open_download.return_value=archive
        api.get_backup.return_value={"slug":"test"}
        api.get_backup_evidence_metadata.return_value={"slug":"test","protected":True,"content":{"homeassistant":True,"private":"omit"},
            "extra":{"password":"never send"},"location_attributes":{"local":"private"}}
        failures=[]
        def worker_loop():
            try:
                for _ in range(3):serve(worker,recv(worker),api,send)
            except Exception as exc:failures.append(exc)
        thread=threading.Thread(target=worker_loop,daemon=True);thread.start()
        remote=ReaderBackups(Channel(reader,"local_hadc_companion"))
        with remote.open_download("test",timeout=30) as stream:
            self.assertEqual(stream.read(),b"disposable test archive")
        self.assertEqual(remote.get_backup("test"),{"slug":"test"})
        meta=remote.get_backup_evidence_metadata("test")
        self.assertEqual(meta["content"],{"homeassistant":True})
        self.assertNotIn("extra",meta)
        self.assertRegex(meta["location_attributes"],r"^[0-9a-f]{64}$")
        api.open_download.assert_called_once_with("test",timeout=30)
        thread.join(2);self.assertFalse(thread.is_alive());self.assertFalse(failures)
        self.assertEqual([call[0] for call in api.method_calls],["open_download","get_backup","get_backup_evidence_metadata"])


    def test_supervisor_actions_outside_backup_contract_are_rejected(self):
        api=Mock()
        for op in ("restore","delete","other"):
            with self.subTest(op=op), self.assertRaises(CandidateError):
                serve(None,{"backup":op,"args":{"slug":"test"}},api,None)
        self.assertFalse(api.method_calls)

    def test_numeric_effects_have_a_closed_grammar(self):
        self.assertEqual(expression("{{ -7.5 }}"),("n|-7.5",None))
        self.assertEqual(expression("{{ states('input_number.unit_price') | float(0) * 2 }}"),
                         ("s|input_number.unit_price|multiply|2","input_number.unit_price"))
        for template in ("{{ now() }}","{{ states('light.test')|float(0) }}","{{ 3 / 2 }}","{{ unavailable }}"):
            with self.subTest(template=template),self.assertRaises(CandidateError):expression(template)
