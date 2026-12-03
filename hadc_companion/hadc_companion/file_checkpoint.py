"""Create a proposal-bound Supervisor full backup and verify encrypted file originals.

Only the local data journal and Supervisor backup storage are mutated. No tar
entry is extracted to a filesystem. Credentials and private source data are
never written to the journal or returned to Desktop.
"""
from contextlib import closing
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import tarfile
import tempfile
import time

from securetar import SecureTarArchive

from .file_backup_evidence import MAX_ARCHIVE_BYTES, SLUG, parse_metadata, need
from .file_bundle_review import exact, hash_ok, prepare
from .file_candidate_review import CandidateError, _read, digest
from .file_revision_vault import source_id
from .source_graph_review import DIR_FLAGS, read_file

MAX_ENTRIES = 200_000
MAX_EXPANDED = 96 * 1024**3
CHUNK = 1024 * 1024
DISK_RESERVE = 1024**3


def require_disk(path,additional=0):
    try:
        space=os.statvfs(path)
        free=space.f_bavail*space.f_frsize
    except OSError:
        raise CandidateError('BACKUP_DISK_SPACE_UNKNOWN') from None
    need(type(additional) is int and additional>=0 and free>=DISK_RESERVE and additional<=free-DISK_RESERVE,
         'BACKUP_DISK_SPACE_LOW')


def utc():
    return datetime.now(timezone.utc).isoformat()


class Journal:
    def __init__(self, data_root):
        directory = Path(data_root) / "file-pilot"
        directory.mkdir(mode=0o700, exist_ok=True)
        d = directory.lstat()
        need(stat.S_ISDIR(d.st_mode) and d.st_uid == os.geteuid() and d.st_mode & 0o077 == 0, "PILOT_PRIVATE_DIR_REQUIRED")
        self.directory = directory
        self.path = directory / "operations.sqlite3"
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            st = os.fstat(fd)
            need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.geteuid() and
                 st.st_mode & 0o077 == 0, "PILOT_PRIVATE_JOURNAL_REQUIRED")
        finally:
            os.close(fd)
        with closing(self.connect()) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS checkpoints (
                request TEXT PRIMARY KEY, target TEXT NOT NULL, proposal TEXT NOT NULL, graph TEXT NOT NULL,
                status TEXT NOT NULL, created TEXT NOT NULL, slug TEXT, receipt TEXT, fault TEXT)""")
            db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS checkpoint_active ON checkpoints(target,proposal)
                WHERE status IN ('BACKUP_REQUESTED','BACKUP_IDENTIFIED','UNKNOWN_BACKUP_OUTCOME')""")

    def connect(self):
        db = sqlite3.connect(self.path, timeout=4, isolation_level=None)
        db.execute("PRAGMA synchronous=FULL")
        return db

    def reserve(self, key, target, proposal, graph):
        try:
            with closing(self.connect()) as db:
                db.execute("INSERT INTO checkpoints VALUES (?,?,?,?,?,?,NULL,NULL,NULL)",
                           (key, target, proposal, graph, "BACKUP_REQUESTED", utc()))
        except sqlite3.IntegrityError:
            raise CandidateError("CHECKPOINT_ALREADY_REQUESTED_USE_HISTORY") from None

    def record(self, key, old, status, *, slug=None, receipt=None, fault=None):
        with closing(self.connect()) as db:
            count = db.execute("""UPDATE checkpoints SET status=?,slug=COALESCE(?,slug),receipt=?,fault=?
                                  WHERE request=? AND status=?""",
                               (status, slug, json.dumps(receipt) if receipt else None, fault, key, old)).rowcount
            need(count == 1, "CHECKPOINT_JOURNAL_STATE_CHANGED")

    def history(self, target):
        need(hash_ok(target), "PILOT_INVALID_TARGET")
        with closing(self.connect()) as db:
            rows = db.execute("""SELECT request,proposal,graph,status,created,slug,fault FROM checkpoints
                                 WHERE target=? ORDER BY rowid DESC LIMIT 40""", (target,)).fetchall()
        return [dict(zip(("request","proposal","graph","status","created","slug","fault"), row)) for row in rows]


class BudgetReader:
    def __init__(self, source, limit, check):
        self.source, self.remaining, self.check = source, limit, check

    def read(self, size=-1):
        self.check()
        amount = min(CHUNK, self.remaining + 1, size if size >= 0 else CHUNK)
        piece = self.source.read(amount)
        self.remaining -= len(piece)
        need(self.remaining >= 0, "BACKUP_DECOMPRESSION_LIMIT")
        return piece


class StrictAbsenceTarInfo(tarfile.TarInfo):
    # TarFile.next normally treats an invalid/truncated subsequent header as
    # EOF. That is not sufficient evidence for absence of a selected path.
    @classmethod
    def fromtarfile(cls, tar):
        try:
            return super().fromtarfile(tar)
        except tarfile.EOFHeaderError:
            need(tar.fileobj.read(tarfile.BLOCKSIZE)==b'\0'*tarfile.BLOCKSIZE,
                 'BACKUP_ABSENCE_TAR_END_INVALID')
            raise
        except tarfile.HeaderError:
            raise CandidateError('BACKUP_ABSENCE_TAR_HEADER_INVALID') from None


def verify_archive(stream, password, slug, binding, originals, check):
    """Verify metadata, a protected HA payload and byte-exact selected regular members."""
    def unique(rows):
        data = {}
        for k, v in rows:
            need(k not in data, "BACKUP_DUPLICATE_METADATA")
            data[k] = v
        return data
    stream.seek(0)
    with SecureTarArchive(mode="r", fileobj=stream, password=password) as outer:
        wanted = {}
        for n, m in enumerate(outer.tar):
            check()
            need(n < 10000, "BACKUP_OUTER_LIMIT")
            name = m.name.removeprefix("./")
            need(not name.startswith("/") and "\\" not in name and ".." not in name.split("/"), "BACKUP_MEMBER_INVALID")
            if name in {"backup.json", "homeassistant.tar.gz"}:
                need(m.isreg() and name not in wanted and m.size > 0, "BACKUP_MEMBER_INVALID")
                wanted[name] = m
        need(len(wanted) == 2 and wanted["backup.json"].size <= CHUNK, "BACKUP_MISSING_CONTENT")
        with outer.tar.extractfile(wanted["backup.json"]) as info:
            m = json.loads(info.read(CHUNK), object_pairs_hook=unique)
        core = m.get("homeassistant")
        need(m.get("slug") == slug and m.get("type") == "full" and m.get("protected") is True and
             m.get("compressed") is True and isinstance(core, dict) and core.get("exclude_database") is False and
             isinstance(core.get("version"), str) and bool(core["version"]) and
             m.get("extra", {}).get("hadc") == binding, "BACKUP_ARCHIVE_METADATA_MISMATCH")
        pending = {"data/"+k:v for k,v in originals.items()}
        observed = set()
        absent={name for name,value in pending.items() if value is None}
        # Unlike a regular preimage, absence must be observed in an archive
        # that positively includes the selected parent and its ancestors.
        absent_parents={"/".join(name.split("/")[:i]) for name in absent for i in range(1,len(name.split("/")))}
        # A byte-exact selected file is not a valid recovery preimage if the
        # archive can reinterpret one of its parent directories as a link or
        # a non-directory member. Verify these entries without extracting.
        parents = {"/".join(name.split("/")[:i]) for name in pending
                   for i in range(1,len(name.split("/")))}
        observed_parents = set()
        with outer.extract_tar(wanted["homeassistant.tar.gz"]) as decrypted:
            with gzip.GzipFile(fileobj=decrypted, mode="rb") as plain:
                limited = BudgetReader(plain, MAX_EXPANDED, check)
                with tarfile.open(fileobj=limited, mode="r|", tarinfo=StrictAbsenceTarInfo if absent else tarfile.TarInfo) as inner:
                    root_directory_seen=False
                    for n, member in enumerate(inner):
                        check()
                        need(n < MAX_ENTRIES, "BACKUP_INNER_LIMIT")
                        if member.name in (".","./"):
                            need(not root_directory_seen and member.isdir() and member.size==0,"BACKUP_MEMBER_INVALID")
                            root_directory_seen=True
                            continue
                        name = member.name.removeprefix("./")
                        need(not name.startswith("/") and "\\" not in name and
                             not any(part in {".", "..", ""} for part in name.split("/")),
                             "BACKUP_MEMBER_INVALID")
                        if name in parents:
                            need(name not in observed_parents and member.isdir() and member.size==0,
                                 "BACKUP_PREIMAGE_PARENT_INVALID")
                            observed_parents.add(name)
                        # A selected regular member must not also be treated
                        # as a directory containing further archive entries.
                        need(not any(name.startswith(selected+"/") for selected in pending),
                             "BACKUP_PREIMAGE_DESCENDANT_INVALID")
                        if name in pending:
                            original = pending[name]
                            need(original is not None,"BACKUP_ABSENCE_CONTRADICTED")
                            need(name not in observed and member.isreg() and member.size == len(original),
                                 "BACKUP_PREIMAGE_INVALID")
                            with inner.extractfile(member) as saved:
                                need(saved.read(len(original)+1) == original, "BACKUP_PREIMAGE_MISMATCH")
                            observed.add(name)
                    if absent:
                        # Read through the stream object as well as the
                        # underlying gzip reader: tarfile can buffer ahead.
                        while tail:=inner.fileobj.read(CHUNK):
                            check()
                            need(not any(tail),'BACKUP_ABSENCE_TAR_TRAILING_DATA')
                while tail:=limited.read(CHUNK):
                    need(not absent or not any(tail),'BACKUP_ABSENCE_TAR_TRAILING_DATA')
            while decrypted.read(CHUNK):
                check()
        need(observed == set(pending)-absent, "BACKUP_PREIMAGE_MISSING")
        need(absent_parents<=observed_parents,"BACKUP_ABSENCE_PARENT_UNPROVEN")
    return core["version"]


def create(root, data_root, client, request, target, paired):
    need(exact(request, ("proposal","request_id","password","expected_files")), "CHECKPOINT_SCHEMA_INVALID")
    key, password = request["request_id"], request["password"]
    need(hash_ok(key) and isinstance(password, str) and 20 <= len(password) <= 256, "CHECKPOINT_INPUT_INVALID")
    bundle = prepare(root, request["proposal"], target)
    files = [{"source_id_sha256":source_id(c), "original_sha256":c.binding.original_sha256,
              "candidate_sha256":digest(c.candidate_bytes)} for c in bundle.candidates]
    need(request["expected_files"] == files and paired(), "CHECKPOINT_CANDIDATE_MISMATCH")
    originals = {c.binding.relative_path:_read(root, c.binding) for c in bundle.candidates}
    if any(c.binding.absent for c in bundle.candidates):
        from .adapter_policy import create_template_owner
        from .source_graph_review import discover
        graph=discover(root)
        fd=os.open(root,DIR_FLAGS)
        try:
            for c in bundle.candidates:
                if c.binding.absent:
                    siblings=create_template_owner(root,graph,c.binding.relative_path)
                    # A positive selected sibling ties the directory to the
                    # actual live include rather than merely missing entries.
                    sibling=siblings[0]
                    witnessed=read_file(fd,sibling)
                    # A mixed cohort may also update the witness file. Do not
                    # replace its already bound before-image with a later read.
                    need(sibling not in originals or originals[sibling]==witnessed,
                         'CHECKPOINT_SOURCE_CHANGED')
                    originals.setdefault(sibling,witnessed)
        finally:os.close(fd)
    binding = {"request":key, "target":target, "proposal":bundle.proposal_sha256, "graph":bundle.graph_sha256}
    return backup_scope(root, data_root, client, password, binding, files, originals, paired,
                        lambda: prepare(root, request["proposal"], target).report() == bundle.report())


def backup_scope(root, data_root, client, password, binding, files, originals, paired, same_sources):
    """Shared Supervisor download, decryption and byte comparison for forward and inverse operations."""
    key = binding["request"]
    need(hash_ok(key) and isinstance(password, str) and 20 <= len(password) <= 256, "CHECKPOINT_INPUT_INVALID")
    need(paired() and same_sources(), "CHECKPOINT_SOURCE_CHANGED")
    fd = os.open(root, DIR_FLAGS)
    try:
        originals["configuration.yaml"] = read_file(fd, "configuration.yaml")
    finally:
        os.close(fd)
    journal = Journal(data_root)
    deadline = time.monotonic() + 3600
    def check():
        need(paired() and time.monotonic() < deadline, "CHECKPOINT_READ_INTERRUPTED")
    require_disk(journal.directory)
    journal.reserve(key, binding["target"], binding["proposal"], binding["graph"])
    status = "BACKUP_REQUESTED"
    try:
        check()
        created = client.create_full_backup("HADC filrevision "+key[:16], password, binding=binding)
        slug = created.get("slug")
        need(isinstance(slug, str) and SLUG.fullmatch(slug), "CHECKPOINT_SLUG_MISSING")
        with closing(journal.connect()) as db:
            need(not db.execute("SELECT 1 FROM checkpoints WHERE target=? AND request!=? AND slug=?",
                                (binding["target"],key,slug)).fetchone(), "CHECKPOINT_SUPERVISOR_SLUG_REUSED")
        journal.record(key, status, "BACKUP_IDENTIFIED", slug=slug)
        status = "BACKUP_IDENTIFIED"
        def info():
            raw = client.get_backup_evidence_metadata(slug)
            need(isinstance(raw, dict) and isinstance(raw.get("extra"), dict) and raw["extra"].get("hadc") == binding and
                 raw.get("compressed") is True, "BACKUP_REQUEST_BINDING_MISMATCH")
            return parse_metadata(raw, slug)
        before = info()
        if before[2] is not None:
            need(type(before[2]) is int and 0<before[2]<=MAX_ARCHIVE_BYTES,'BACKUP_SIZE_MISMATCH')
            require_disk(journal.directory,before[2])
        h = hashlib.sha256()
        count = 0
        with tempfile.TemporaryFile(dir=journal.directory) as local:
            with client.open_download(slug, timeout=60) as download:
                while True:
                    check()
                    part = download.read(CHUNK)
                    if not part: break
                    count += len(part)
                    need(count <= MAX_ARCHIVE_BYTES, "BACKUP_SIZE_LIMIT")
                    require_disk(journal.directory,len(part))
                    local.write(part)
                    h.update(part)
            need(count > 0 and (before[2] is None or before[2] == count), "BACKUP_SIZE_MISMATCH")
            version = verify_archive(local, password, slug, binding, originals, check)
        need(info() == before and before[1] == version, "BACKUP_METADATA_CHANGED")
        need(same_sources(), "CHECKPOINT_SOURCE_CHANGED")
        check()
        receipt = {"schema":"hadc.file-checkpoint.v1", **binding, "slug":slug, "archive_sha256":h.hexdigest(),
                   "archive_size_bytes":count, "core_version":version, "files":files, "checked_at":utc(),
                   "status":"ENCRYPTED_PREIMAGES_MATCH", "write_authorized":False, "restore_executed":False}
        journal.record(key, status, "ENCRYPTED_PREIMAGES_MATCH", receipt=receipt)
        return receipt
    except Exception as exc:
        fault = str(exc) if isinstance(exc, CandidateError) else "CHECKPOINT_VERIFICATION_FAILED"
        journal.record(key, status, "UNKNOWN_BACKUP_OUTCOME" if status == "BACKUP_REQUESTED" else "CHECKPOINT_UNVERIFIED", fault=fault)
        raise CandidateError(fault) from None
