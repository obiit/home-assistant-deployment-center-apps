"""Generic broker trust boundary. Legacy wire identifiers remain stable for compatibility."""
import base64
import json
import os
from pathlib import Path
import re
import stat
from .file_bundle_review import canonical, hash_ok
from .file_candidate_review import CandidateError, digest
from .scoped_file_revision import need

def strict_json(raw):
    def unique(pairs):
        obj = dict(pairs)
        need(len(obj) == len(pairs), "REVISION_DUPLICATE_FIELD")
        return obj
    def invalid(_):
        raise CandidateError("REVISION_INVALID_JSON")
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)

def decode(value, limit):
    need(isinstance(value, str) and 0 < len(value) <= 4*((limit+2)//3), "REVISION_FIELD_SIZE")
    try:
        result = base64.b64decode(value, validate=True)
    except ValueError:
        raise CandidateError("REVISION_INVALID_ENCODING") from None
    need(0 < len(result) <= limit, "REVISION_FIELD_SIZE")
    return result

def mount_evidence(config, data, mountinfo, *, ordinary=True):
    """Use kernel-reported HAOS bind sources, separate mountpoints and their actual device/inode.
    Refuse nested mounts or a mirrored directory even when its file hashes match.
    """
    need(str(config) == "/homeassistant" and str(data) == "/data", "REVISION_SUPERVISOR_MOUNTS_REQUIRED")
    need(ordinary is True, "REVISION_LEGACY_WRITER_DISABLED")
    records = {}
    for line in mountinfo.splitlines():
        left, sep, right = line.partition(" - ")
        fields, fs = left.split(), right.split()
        need(sep and len(fields) >= 6 and len(fs) >= 3, "REVISION_MOUNTINFO_INVALID")
        location = fields[4]
        need(not location.startswith("/homeassistant/") and not location.startswith("/data/"), "REVISION_NESTED_MOUNT")
        if location not in ("/homeassistant","/data"):
            continue
        need(location not in records and "rw" in fields[5].split(",") and fs[0] in {"ext4","xfs","btrfs"},
             "REVISION_MOUNT_UNSUPPORTED")
        records[location] = (fields[2],fields[3],fs[0])
    need(set(records) == {"/homeassistant","/data"}, "REVISION_SUPERVISOR_MOUNTS_REQUIRED")
    device, origin, filesystem = records["/homeassistant"]
    data_dev, private_path, private_fs = records["/data"]
    source = re.fullmatch(r"(.*)/supervisor/(?:apps|addons)/data/([a-z0-9]+_hadc_companion)", private_path)
    need(source and origin == source.group(1) + "/supervisor/homeassistant" and device == data_dev and filesystem == private_fs,
         "REVISION_SUPERVISOR_MOUNT_MISMATCH")
    folder = source.group(2)
    return folder, origin, private_path, device

def installed_mount(*, ordinary=True):
    root, data = Path("/homeassistant"), Path("/data")
    scope = mount_evidence(root, data, Path("/proc/self/mountinfo").read_text(),ordinary=ordinary)
    stats = [p.lstat() for p in (root,data)]
    need(all(stat.S_ISDIR(s.st_mode) for s in stats) and stats[0].st_dev == stats[1].st_dev and
         all(not os.statvfs(p).f_flag & os.ST_RDONLY for p in (root,data)) and
         scope[3] == f"{os.major(stats[0].st_dev)}:{os.minor(stats[0].st_dev)}", "REVISION_CONFIG_READ_ONLY_OR_UNBOUND")
    profile = Path("/proc/self/attr/apparmor/current")
    if not profile.exists():
        profile = Path("/proc/self/attr/current")
    label = profile.read_text().rstrip("\n\0")
    need(label == scope[0] + "//broker" + " (enforce)", "REVISION_APPARMOR_ENFORCEMENT_REQUIRED")
    return scope[0], digest(canonical([*scope, label, [s.st_ino for s in stats]]))

def enrollment(target, certificate, pairing, key):
    parts = (target, certificate.lower(), pairing, key)
    need(all(hash_ok(p) for p in parts), "REVISION_ENROLLMENT_INVALID")
    return digest(("HADC-FILE-ENROL-1\n" + "\n".join(parts)).encode("ascii"))
