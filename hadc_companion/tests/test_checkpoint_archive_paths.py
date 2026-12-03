"""Exercise the real streaming preimage parser using synthetic unencrypted TARs.
The SecureTar boundary alone is replaced. No encrypted backup is qualified.
"""
import gzip
import io
import json
import tarfile
import unittest
from unittest.mock import patch
from hadc_companion.file_candidate_review import CandidateError
from hadc_companion.file_checkpoint import verify_archive


def archive(entries):
    out=io.BytesIO()
    with tarfile.open(fileobj=out,mode="w") as tar:
        for name,kind,content in entries:
            member=tarfile.TarInfo(name);member.type=kind
            if kind==tarfile.REGTYPE:
                member.size=len(content);tar.addfile(member,io.BytesIO(content))
            else:
                if kind in (tarfile.SYMTYPE,tarfile.LNKTYPE):member.linkname=content
                tar.addfile(member)
    return out.getvalue()


class CheckpointArchivePathTests(unittest.TestCase):
    def verify(self, entries, absent=False, suffix=b"", raw_inner=None, extra_originals=None):
        binding={"request":"a"*64,"target":"b"*64}
        metadata=json.dumps({"slug":"test","type":"full","protected":True,"compressed":True,
            "homeassistant":{"version":"2026.11.3","exclude_database":False},"extra":{"hadc":binding}}).encode()
        inner=gzip.compress((archive(entries) if raw_inner is None else raw_inner)+suffix)
        outer=archive([("backup.json",tarfile.REGTYPE,metadata),("homeassistant.tar.gz",tarfile.REGTYPE,inner)])
        class FixtureArchive:
            def __init__(self,mode,fileobj,password):self.tar=tarfile.open(fileobj=fileobj,mode="r:")
            def __enter__(self):return self
            def __exit__(self,*args):self.tar.close()
            def extract_tar(self,member):return self.tar.extractfile(member)
        with patch("hadc_companion.file_checkpoint.SecureTarArchive",FixtureArchive):
            return verify_archive(io.BytesIO(outer),"fixture-only","test",binding,
                {"configuration.yaml":b"template: []\n","hadc-managed/source.yaml":b"data\n",**({"hadc-managed/new.yaml":None} if absent else {}),**(extra_originals or {})},lambda:None)
    def test_exact_preimages_with_directory_entries(self):
        entries=[("data",tarfile.DIRTYPE,None),("data/hadc-managed",tarfile.DIRTYPE,None),
                 ("data/configuration.yaml",tarfile.REGTYPE,b"template: []\n"),
                 ("data/hadc-managed/source.yaml",tarfile.REGTYPE,b"data\n")]
        self.assertEqual(self.verify(entries),"2026.11.3")
        # TARs need not contain explicit parent directory entries.
        self.assertEqual(self.verify(entries[2:]),"2026.11.3")
    def test_parent_links_regular_files_and_duplicate_directories_rejected(self):
        selected=[("data/configuration.yaml",tarfile.REGTYPE,b"template: []\n"),
                  ("data/hadc-managed/source.yaml",tarfile.REGTYPE,b"data\n")]
        for parent in ("data","data/hadc-managed"):
            for kind,content in ((tarfile.SYMTYPE,"somewhere"),(tarfile.LNKTYPE,"somewhere"),(tarfile.REGTYPE,b"wrong")):
                with self.subTest(parent=parent,kind=kind),self.assertRaisesRegex(CandidateError,"BACKUP_PREIMAGE_PARENT_INVALID"):
                    self.verify(selected+[(parent,kind,content)])
        with self.assertRaisesRegex(CandidateError,"BACKUP_PREIMAGE_PARENT_INVALID"):
            self.verify(selected+[("data/hadc-managed",tarfile.DIRTYPE,None),("./data/hadc-managed",tarfile.DIRTYPE,None)])
    def test_descendant_of_selected_regular_member_rejected(self):
        with self.assertRaisesRegex(CandidateError,"BACKUP_PREIMAGE_DESCENDANT_INVALID"):
            self.verify([("data/configuration.yaml",tarfile.REGTYPE,b"template: []\n"),
                         ("data/hadc-managed/source.yaml",tarfile.REGTYPE,b"data\n"),
                         ("data/hadc-managed/source.yaml/extra",tarfile.REGTYPE,b"other")])

    def test_absence_requires_complete_archive_and_explicit_parents(self):
        entries=[("data",tarfile.DIRTYPE,None),("data/hadc-managed",tarfile.DIRTYPE,None),
                 ("data/configuration.yaml",tarfile.REGTYPE,b"template: []\n"),
                 ("data/hadc-managed/source.yaml",tarfile.REGTYPE,b"data\n")]
        self.assertEqual(self.verify(entries,absent=True),"2026.11.3")
        with self.assertRaisesRegex(CandidateError,"BACKUP_ABSENCE_PARENT_UNPROVEN"):
            self.verify(entries[1:],absent=True)
        for kind,content in ((tarfile.REGTYPE,b""),(tarfile.DIRTYPE,None),(tarfile.SYMTYPE,"source.yaml"),(tarfile.LNKTYPE,"data/hadc-managed/source.yaml")):
            with self.subTest(kind=kind),self.assertRaisesRegex(CandidateError,"BACKUP_ABSENCE_CONTRADICTED"):
                self.verify(entries+[("data/hadc-managed/new.yaml",kind,content)],absent=True)
        with self.assertRaisesRegex(CandidateError,"BACKUP_PREIMAGE_DESCENDANT_INVALID"):
            self.verify(entries+[("data/hadc-managed/new.yaml/extra",tarfile.REGTYPE,b"x")],absent=True)
        with self.assertRaisesRegex(CandidateError,"BACKUP_ABSENCE_TAR_TRAILING_DATA"):
            self.verify(entries,absent=True,suffix=archive([("data/hadc-managed/new.yaml",tarfile.REGTYPE,b"x")]))
        # Four entries occupy six 512-byte blocks including file padding.
        valid=archive(entries)
        with self.assertRaises(CandidateError):
            self.verify([],absent=True,raw_inner=valid[:3072]+b"X"*512+b"\0"*1024)

    def test_mixed_archive_proves_every_absence_and_existing_preimage(self):
        entries=[("data",tarfile.DIRTYPE,None),("data/hadc-managed",tarfile.DIRTYPE,None),
                 ("data/configuration.yaml",tarfile.REGTYPE,b"template: []\n"),
                 ("data/hadc-managed/source.yaml",tarfile.REGTYPE,b"data\n"),
                 ("data/rest.yaml",tarfile.REGTYPE,b"rest preimage")]
        extra={"hadc-managed/new_two.yaml":None,"rest.yaml":b"rest preimage"}
        self.assertEqual(self.verify(entries,absent=True,extra_originals=extra),"2026.11.3")
        with self.assertRaisesRegex(CandidateError,"BACKUP_PREIMAGE_MISSING"):
            self.verify(entries[:-1],absent=True,extra_originals=extra)
        with self.assertRaisesRegex(CandidateError,"BACKUP_ABSENCE_CONTRADICTED"):
            self.verify(entries+[("data/hadc-managed/new_two.yaml",tarfile.REGTYPE,b"")],absent=True,extra_originals=extra)

    def test_backup_spool_requires_free_reserve(self):
        from types import SimpleNamespace
        from hadc_companion.file_checkpoint import require_disk,DISK_RESERVE
        with patch("hadc_companion.file_checkpoint.os.statvfs",return_value=SimpleNamespace(f_bavail=DISK_RESERVE+10,f_frsize=1)):
            require_disk("unused",10)
            with self.assertRaisesRegex(CandidateError,"BACKUP_DISK_SPACE_LOW"):
                require_disk("unused",11)
        with patch("hadc_companion.file_checkpoint.os.statvfs",side_effect=OSError()):
            with self.assertRaisesRegex(CandidateError,"BACKUP_DISK_SPACE_UNKNOWN"):
                require_disk("unused")
