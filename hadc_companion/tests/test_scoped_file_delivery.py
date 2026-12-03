import copy
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import os
from tempfile import TemporaryDirectory
import tarfile
import unittest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from securetar import SecureTarArchive

from hadc_companion.file_checkpoint import create, Journal
from hadc_companion.file_bundle_review import canonical, prepare
from hadc_companion.file_candidate_review import digest, CandidateError
from hadc_companion.source_content_review import graph_sha256
from hadc_companion.source_graph_review import discover
from hadc_companion.adapter_policy import scoped_materializer
from hadc_companion.scoped_file_revision import ScopedRevision, REVIEW, EXECUTE


class ArchiveSupervisor:
    """Supervisor API test double; the encrypted archive uses the real HA library."""
    def __init__(self, root, *, cipher=3, directory_entries=False):
        self.root=root
        self.cipher=cipher
        self.directory_entries=directory_entries
        self.calls=0
        self.date=datetime.now(timezone.utc).isoformat()
        self.fault=None

    def create_full_backup(self,name,password,*,binding):
        self.calls+=1
        slug="pilot"+binding["request"][:12]
        m={"slug":slug,"type":"full","protected":True,"compressed":True,"date":self.date,"extra":{"hadc":binding},
           "homeassistant":{"version":"2026.11.2","exclude_database":False}}
        self.detail={**m,"homeassistant":"2026.11.2","homeassistant_exclude_database":False}
        stream=io.BytesIO()
        def add(tar,name,content):
            member=tarfile.TarInfo(name);member.size=len(content)
            tar.addfile(member,io.BytesIO(content))
        with SecureTarArchive(mode="w",fileobj=stream,password=password,create_version=self.cipher) as outer:
            add(outer.tar,"backup.json",json.dumps(m).encode())
            with outer.create_tar("homeassistant.tar.gz",gzip=True) as inner:
                if self.directory_entries:
                    for path in [self.root, *(p for p in self.root.rglob("*") if p.is_dir())]:
                        name="data" if path==self.root else "data/"+path.relative_to(self.root).as_posix()
                        member=tarfile.TarInfo(name)
                        member.type=tarfile.DIRTYPE
                        inner.addfile(member)
                if self.fault in ("root-directory","duplicate-root","root-link","root-file"):
                    for _ in range(2 if self.fault=="duplicate-root" else 1):
                        entry=tarfile.TarInfo(".")
                        entry.type={"root-link":tarfile.SYMTYPE,"root-file":tarfile.REGTYPE}.get(self.fault,tarfile.DIRTYPE)
                        inner.addfile(entry)
                if self.fault=="parent-path":add(inner,"data/pre/../configuration.yaml",b"")
                for path in self.root.rglob("*"):
                    if path.is_file():
                        name="data/"+path.relative_to(self.root).as_posix()
                        if self.fault=="missing" and name.endswith(".yaml") and name != "data/configuration.yaml":continue
                        data=path.read_bytes()
                        add(inner,name,data+b"x" if self.fault=="different" and name.endswith(".yaml") and name != "data/configuration.yaml" else data)
                        if self.fault=="duplicate" and name.endswith(".yaml") and name != "data/configuration.yaml":add(inner,name,data)
        self.archive=stream.getvalue()
        self.detail["size_bytes"]=len(self.archive)
        return {"slug":slug}

    def get_backup_evidence_metadata(self,slug):return copy.deepcopy(self.detail)
    def open_download(self,slug,timeout=60):return io.BytesIO(self.archive)


def signed(key,prefix,payload):
    r,s=decode_dss_signature(key.sign(prefix+canonical(payload),ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32,"big")+s.to_bytes(32,"big")


class ScopedFileDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory()
        base=Path(self.tmp.name)
        self.root=base/"config"; self.root.mkdir()
        self.data=base/"data";self.data.mkdir()
        (self.root/"configuration.yaml").write_text("template: !include hadc-managed/sample_measurement.yaml\n")
        self.script=self.root/"hadc-managed/sample_measurement.yaml";self.script.parent.mkdir()
        self.original=b"- sensor:\n  - name: Sample measurement\n    unique_id: arbitrary_measurement\n    state: '{{ 2 }}'\n";self.script.write_bytes(self.original)
        self.target="a"*64; self.request="f"*64
        graph=discover(self.root)
        self.proposal={"schema":"hadc.file-change-proposal.v1","target_sha256":self.target,"source_graph_sha256":graph_sha256(graph),
                       "files":[{"operation":"EDIT_TEMPLATE_SCALARS","edits":[{"operation":"REPLACE_SCALAR","node_path":[0,"sensor",0,"state"],"old_scalar_sha256":digest(b"{{ 2 }}"),"new_template":"{{ 3 }}"}],
                       "source_id_sha256":digest(b"TEMPLATE\nhadc-managed/sample_measurement.yaml"),
                       "original_sha256":digest(self.original)}]}
        rows=prepare(self.root,self.proposal,self.target).report()["files"]
        self.payload={"request_id":self.request,"password":"generated-test-only-passphrase","proposal":self.proposal,
                      "expected_files":[{k:f[k] for k in ("source_id_sha256","original_sha256","candidate_sha256")} for f in rows]}
        self.api=ArchiveSupervisor(self.root)
        self.key=ec.generate_private_key(ec.SECP256R1())
        self.spki=self.key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    def tearDown(self):self.tmp.cleanup()
    def checkpoint(self):
        return create(self.root,self.data,self.api,self.payload,self.target,lambda:True)
    def engine(self):return ScopedRevision(self.root,self.data,self.target,self.spki,file_policy=lambda root, proposal, target: scoped_materializer(root, proposal, target, [self.proposal["files"][0]["source_id_sha256"]], []))
    def dispatch(self,engine,kind,hook=None):
        request = self.request
        if kind == "RESTORE":
            request = "1"*64
            engine.restore_checkpoint(request, self.applied, self.proposal, self.payload["password"], self.api, lambda:True)
        p,_=engine.plan(request,self.proposal,kind)
        result = engine.execute(p,signed(self.key,REVIEW,p),signed(self.key,EXECUTE,p),self.proposal,before_exchange=hook)
        if kind == "APPLY": self.applied = result["revision"]
        return result

    def test_protected_archive_and_signed_disk_return_after_reopen(self):
        receipt=self.checkpoint()
        self.assertEqual(receipt["archive_sha256"],digest(self.api.archive))
        self.assertFalse(receipt["write_authorized"])
        apply=self.dispatch(self.engine(),"APPLY")
        self.assertEqual(apply["status"],"FILES_VERIFIED")
        self.assertIn(b"{{ 3 }}",self.script.read_bytes())
        with self.assertRaisesRegex(CandidateError,"FRESH_RECOVERY_BACKUP"):
            self.engine().plan(self.request,self.proposal,"RESTORE")
        restored=self.dispatch(self.engine(),"RESTORE")
        self.assertEqual(self.api.calls,2)
        self.assertNotEqual(restored["checkpoint"], apply["checkpoint"])
        self.assertNotEqual(restored["archive"], apply["archive"])
        self.assertEqual(restored["parent"],apply["revision"])
        self.assertEqual(self.script.read_bytes(),self.original)
        self.assertEqual(self.engine().report(restored["revision"])["status"],"FILES_VERIFIED")

    def test_supervisor_root_directory_marker(self):
        self.api.fault="root-directory"
        self.assertEqual(self.checkpoint()["status"],"ENCRYPTED_PREIMAGES_MATCH")
        for fault in ("duplicate-root","root-link","root-file","parent-path"):
            self.api.fault=fault
            self.payload["request_id"]=digest(fault.encode())
            with self.subTest(fault=fault), self.assertRaisesRegex(CandidateError,"BACKUP_MEMBER_INVALID"):
                self.checkpoint()

    def test_securetar_v2(self):
        self.api.cipher=2
        self.assertEqual(self.checkpoint()["status"],"ENCRYPTED_PREIMAGES_MATCH")

    def test_duplicate_request_does_not_create_second_backup(self):
        self.checkpoint()
        with self.assertRaisesRegex(CandidateError,"ALREADY_REQUESTED"): self.checkpoint()
        self.assertEqual(self.api.calls,1)

    def test_changed_missing_and_duplicated_encrypted_original(self):
        for fault in ("different","missing","duplicate"):
            with self.subTest(fault=fault):
                self.api.fault=fault
                self.payload["request_id"]=hashlib.sha256(fault.encode()).hexdigest()
                with self.assertRaises(CandidateError):self.checkpoint()
                self.assertEqual(Journal(self.data).history(self.target)[0]["status"],"CHECKPOINT_UNVERIFIED")
        self.assertEqual(self.script.read_bytes(),self.original)

    def test_two_distinct_signatures_and_target_required(self):
        self.checkpoint();engine=self.engine()
        p,_=engine.plan(self.request,self.proposal,"APPLY")
        with self.assertRaisesRegex(CandidateError,"SIGNATURE"):
            engine.execute(p,signed(self.key,REVIEW,p),signed(self.key,REVIEW,p),self.proposal)
        p["target"]="b"*64
        with self.assertRaisesRegex(CandidateError,"SIGNED_SCOPE"):
            engine.execute(p,signed(self.key,REVIEW,p),signed(self.key,EXECUTE,p),self.proposal)
        self.assertEqual(self.script.read_bytes(),self.original)

    def test_external_change_after_install_blocks_return(self):
        self.checkpoint();self.dispatch(self.engine(),"APPLY")
        self.script.write_text("# external editor\n")
        with self.assertRaisesRegex(CandidateError,"DRIFT"):self.dispatch(self.engine(),"RESTORE")
        self.assertEqual(self.script.read_text(),"# external editor\n")

    def test_original_mode_change_blocks_automatic_return(self):
        self.checkpoint();self.dispatch(self.engine(),"APPLY")
        self.script.chmod(0o600 if self.script.stat().st_mode & 0o077 else 0o640)
        with self.assertRaisesRegex(CandidateError,"METADATA_DRIFT"):self.dispatch(self.engine(),"RESTORE")

    def test_other_source_drift_during_install_is_held(self):
        self.checkpoint()
        result=self.dispatch(self.engine(),"APPLY",lambda _: (self.root/"configuration.yaml").write_text("template: !include hadc-managed/sample_measurement.yaml\n# separate edit\n"))
        self.assertEqual(result["status"],"MANUAL_HOLD")
        self.assertEqual(result["fault"],"REVISION_OTHER_SOURCE_CHANGED")

    def test_race_preserves_displaced_edit_and_freezes_future_plans(self):
        self.checkpoint();r=self.dispatch(self.engine(),"APPLY",lambda _:self.script.write_bytes(b"# external"))
        self.assertEqual(self.engine().report(r["revision"])["status"],"MANUAL_HOLD")
        self.assertTrue(any(p.read_bytes()==b"# external" for p in self.script.parent.glob(".hadc-stage-*")))
        with self.assertRaisesRegex(CandidateError,"HELD"):self.dispatch(self.engine(),"RESTORE")

    def test_generic_scalar_broker_with_unknown_source_and_fresh_restore(self):
        import base64
        from hadc_companion.scalar_writer import operate
        from hadc_companion.isolated_broker import scope
        approved=[self.proposal["files"][0]["source_id_sha256"]]
        scope(self.root,self.proposal,self.target)
        self.checkpoint()
        def invoke(action,call):
            return operate(self.root,self.data,self.target,self.spki,"c"*64,action,call,lambda:True,self.api,lambda:approved)
        def apply(request):
            plan=invoke("plan",request); wire=base64.b64decode(plan["wire"]); obj=json.loads(wire)
            self.assertEqual(plan["effects"],[["arbitrary_measurement","n|2","n|3"]] if request["kind"]=="APPLY" else [["arbitrary_measurement","n|3","n|2"]])
            return invoke("execute",{**request,"wire":plan["wire"],"review":base64.b64encode(signed(self.key,REVIEW,obj)).decode(),"consent":base64.b64encode(signed(self.key,EXECUTE,obj)).decode()})
        request={"proposal":self.proposal,"kind":"APPLY","checkpoint":self.request}
        self.assertEqual(invoke("history",{})["revisions"],[])
        result=apply(request); self.assertEqual(result["status"],"FILES_VERIFIED")
        self.assertIn(b"{{ 3 }}",self.script.read_bytes())
        with self.assertRaises(CandidateError):apply(request)
        cp="1"*64
        invoke("recovery-backup",{"request":cp,"parent":result["revision"],"proposal":self.proposal,"password":self.payload["password"]})
        returned=apply({**request,"kind":"RESTORE","checkpoint":cp})
        self.assertEqual(returned["status"],"FILES_VERIFIED")
        self.assertEqual(self.script.read_bytes(),self.original)
