"""Independent, read-only Supervisor archive and file-candidate correlation.

Not a backup creation, decryption, restore, candidate validation or writer gate.
The caller's expected hash is checked against an actual Supervisor byte stream;
missing metadata is UNKNOWN, never inferred from sanitized default values.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import re
import time

from .file_bundle_review import prepare, hash_ok, exact
from .file_candidate_review import CandidateError

MAX_ARCHIVE_BYTES = 64 * 1024**3
MAX_SECONDS = 900
SLUG = re.compile(r'[A-Za-z0-9_-]{1,80}\Z')


def need(ok, code):
    if not ok:
        raise CandidateError(code)


def metadata(client, slug):
    return parse_metadata(client.get_backup_evidence_metadata(slug), slug)


def parse_metadata(raw, slug):
    need(type(raw) is dict and raw.get('slug') == slug and raw.get('type') == 'full' and
         raw.get('protected') is True and raw.get('homeassistant_exclude_database') is False,
         'BACKUP_METADATA_UNPROVEN')
    # Require explicit HA inclusion, not bool coercion of strings or defaults.
    content = raw.get('content')
    detail = raw.get('homeassistant')
    # /info uses the Core version; the older list-shaped contract uses a boolean.
    version = isinstance(detail, str) and re.fullmatch(r'[0-9]+(?:\.[0-9]+)+(?:[a-z0-9.+-]*)', detail)
    if 'content' in raw:
        need(type(content) is dict and content.get('homeassistant') is True and
             ('homeassistant' not in raw or detail is True or version), 'BACKUP_HA_INCLUSION_UNPROVEN')
    else:
        need(detail is True or version, 'BACKUP_HA_INCLUSION_UNPROVEN')
    try:
        date = datetime.fromisoformat(raw['date'])
        need(date.tzinfo is not None, 'BACKUP_DATE_UNPROVEN')
        date = date.astimezone(timezone.utc)
    except (KeyError, TypeError, ValueError, OverflowError):
        raise CandidateError('BACKUP_DATE_UNPROVEN') from None
    age = (datetime.now(timezone.utc) - date).total_seconds()
    need(-5 <= age <= 3600, 'BACKUP_NOT_FRESH')
    return (date.isoformat(), raw.get('homeassistant'), raw.get('size_bytes'),
            raw.get('compressed'), raw.get('location'), raw.get('location_attributes'))


def verify(root, client, payload, target, still_paired, clock=time.monotonic):
    need(exact(payload, ('proposal','backup_slug','archive_sha256','archive_size_bytes','expected_files')),
         'FILE_BACKUP_REQUEST_INVALID')
    slug, expected, size = (payload[k] for k in ('backup_slug','archive_sha256','archive_size_bytes'))
    need(type(slug) is str and SLUG.fullmatch(slug) and hash_ok(expected) and
         type(size) is int and 0 < size <= MAX_ARCHIVE_BYTES, 'FILE_BACKUP_INPUT_INVALID')
    expected_files = payload['expected_files']
    need(type(expected_files) is list and 1 <= len(expected_files) <= 8 and all(
        exact(f, ('source_id_sha256','original_sha256','candidate_sha256')) and all(hash_ok(v) for v in f.values())
        for f in expected_files), 'FILE_BACKUP_FILE_BINDING_INVALID')
    def observe():
        need(still_paired(), 'PAIRING_CHANGED')
        bundle = prepare(root, payload['proposal'], target)
        actual = [{k: f[k] for k in ('source_id_sha256','original_sha256','candidate_sha256')}
                  for f in bundle.report()['files']]
        need(actual == expected_files, 'FILE_BACKUP_CANDIDATES_CHANGED')
        return bundle
    deadline = clock() + MAX_SECONDS
    before = observe()
    date = metadata(client, slug)
    need(clock() < deadline and still_paired(), 'BACKUP_READ_INTERRUPTED')
    digest = hashlib.sha256()
    count = 0
    with client.open_download(slug, timeout=30) as stream:
        while True:
            need(clock() < deadline and still_paired(), 'BACKUP_READ_INTERRUPTED')
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            count += len(chunk)
            need(count <= size, 'BACKUP_SIZE_MISMATCH')
            digest.update(chunk)
    need(count == size and digest.hexdigest() == expected, 'BACKUP_ARCHIVE_MISMATCH')
    need(metadata(client, slug) == date, 'BACKUP_METADATA_CHANGED')
    after = observe()
    need(before.report() == after.report(), 'FILE_BACKUP_CANDIDATES_CHANGED')
    need(clock() < deadline and still_paired(), 'BACKUP_READ_INTERRUPTED')
    return {'schema':'hadc.file-backup-evidence.v1', 'status':'SUPERVISOR_ARCHIVE_AND_CANDIDATES_MATCH_READ_ONLY',
            'target_sha256':target, 'proposal_sha256':before.proposal_sha256,
            'source_graph_sha256':before.graph_sha256, 'backup_slug':slug, 'archive_sha256':expected,
            'archive_size_bytes':count, 'backup_created_at':date[0], 'files':expected_files,
            'supervisor_archive_hash_matched':True, 'supervisor_metadata_declares_protected_full_ha_and_database':True,
            'source_preimages_verified_in_archive':False, 'backup_created_after_review_verified':False,
            'restore_executed':False, 'configuration_mount_verified':False, 'ha_candidate_validated':False,
            'write_authorized':False, 'rollback_authorized':False, 'automatic_retry_authorized':False}
