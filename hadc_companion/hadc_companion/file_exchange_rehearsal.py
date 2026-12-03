"""Offline exact-byte file-exchange rehearsal, NOT a HA installation adapter.

The public function only mutates a fresh TemporaryDirectory owned by this
process. It never receives a Home Assistant configuration root. The internal
primitive is deliberately not reachable through Companion's network API.
No activation, reload, general code execution or rollback is performed.

Linux RENAME_EXCHANGE preserves a displaced concurrent original even if an
external noncooperating writer races the last precondition check. It is not a
filesystem compare-and-swap; a race may still activate the new file. Such an
outcome is a hard hold, not a success or permission to retry/rollback.
"""
from __future__ import annotations

import ctypes
import os
import secrets
import stat
import tempfile
from pathlib import Path
from typing import Callable

from .file_candidate_review import digest, Candidate
from .source_graph_review import MAX_FILE

RENAME_NOREPLACE=1
RENAME_EXCHANGE=2

class ExchangeError(Exception):
    pass


def _read_at(parent, name):
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size>MAX_FILE:
            raise ExchangeError('UNSAFE_FILE')
        data=bytearray()
        while len(data)<=MAX_FILE:
            part=os.read(fd,min(65536,MAX_FILE+1-len(data)))
            if not part: break
            data.extend(part)
        after=os.fstat(fd)
        entry=os.stat(name,dir_fd=parent,follow_symlinks=False)
        def key(s): return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink)
        if key(before)!=key(after) or key(before)!=key(entry) or len(data)!=before.st_size:
            raise ExchangeError('FILE_CHANGED_DURING_READ')
        return bytes(data),before
    finally: os.close(fd)


def _rename(parent,name,stage,flags):
    try:
        rename=ctypes.CDLL(None,use_errno=True).renameat2
    except AttributeError:
        raise ExchangeError('ATOMIC_EXCHANGE_UNSUPPORTED') from None
    rename.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
    rename.restype=ctypes.c_int
    if rename(parent,os.fsencode(name),parent,os.fsencode(stage),flags)!=0:
        raise OSError(ctypes.get_errno(),'ATOMIC_RENAME_FAILED')


def _exchange(parent,name,stage):
    _rename(parent,name,stage,RENAME_EXCHANGE)


def _move_absent(parent,name,destination):
    # Atomic no-clobber move on the same filesystem. Failure is a hold;
    # never fall back to os.rename (which can replace a foreign file).
    _rename(parent,name,destination,RENAME_NOREPLACE)


def _fixture_exchange(parent,name,original,candidate,record:Callable[[str],None],before_exchange=None):
    # The caller of this internal fixture primitive is the isolated rehearsal.
    # No actual HA file path, persistent config mount or user-selected root.
    stage='.hadc-stage-'+secrets.token_hex(16)
    old,oldmeta=_read_at(parent,name)
    if old!=original: raise ExchangeError('ORIGINAL_MISMATCH')
    if oldmeta.st_uid!=os.geteuid() or oldmeta.st_mode & 0o7000:
        raise ExchangeError('ORIGINAL_METADATA_UNSUPPORTED')
    record('INTENT_DURABLY_RECORDED')
    fd=os.open(stage,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600,dir_fd=parent)
    try:
        with os.fdopen(fd,'wb',closefd=False) as handle:
            handle.write(candidate); handle.flush()
        os.fchmod(fd,stat.S_IMODE(oldmeta.st_mode))
        if os.fstat(fd).st_gid!=oldmeta.st_gid:
            raise ExchangeError('ORIGINAL_GROUP_UNSUPPORTED')
        os.fsync(fd)
    finally: os.close(fd)
    os.fsync(parent)
    new,stagemeta=_read_at(parent,stage)
    if new!=candidate: raise ExchangeError('STAGED_BYTES_CHANGED')
    latest,latestmeta=_read_at(parent,name)
    if latest!=original or (latestmeta.st_dev,latestmeta.st_ino,latestmeta.st_mtime_ns,latestmeta.st_ctime_ns)!=(
        oldmeta.st_dev,oldmeta.st_ino,oldmeta.st_mtime_ns,oldmeta.st_ctime_ns):
        raise ExchangeError('SOURCE_CHANGED_BEFORE_EXCHANGE')
    record('EXCHANGE_DISPATCH_INTENT')
    if before_exchange is not None: before_exchange(parent,name)
    _exchange(parent,name,stage)
    os.fsync(parent)
    displaced,displacedmeta=_read_at(parent,stage)
    first,firstmeta=_read_at(parent,name)
    second,secondmeta=_read_at(parent,name)
    if (displaced!=original or (displacedmeta.st_dev,displacedmeta.st_ino)!=(oldmeta.st_dev,oldmeta.st_ino) or
        first!=candidate or second!=candidate or
        (firstmeta.st_dev,firstmeta.st_ino)!=(stagemeta.st_dev,stagemeta.st_ino) or
        (firstmeta.st_dev,firstmeta.st_ino,firstmeta.st_mtime_ns,firstmeta.st_ctime_ns)!=(secondmeta.st_dev,secondmeta.st_ino,secondmeta.st_mtime_ns,secondmeta.st_ctime_ns)):
        # Keep the displaced file; do not perform a second write. Only the
        # fixture is ever affected by this module.
        record('EXCHANGE_OUTCOME_CONFLICT_HOLD')
        return {'status':'MANUAL_HOLD','displaced_sha256':digest(displaced),'observed_sha256':digest(second),
                'displaced_preserved':True,'candidate_exact':False}
    record('EXCHANGE_BYTES_VERIFIED')
    return {'status':'FIXTURE_BYTES_VERIFIED','displaced_sha256':digest(displaced),'observed_sha256':digest(second),
            'displaced_preserved':True,'candidate_exact':True}


def rehearse(candidate:Candidate,original:bytes,*,_before_exchange=None):
    if (not isinstance(original,bytes) or digest(original)!=candidate.binding.original_sha256 or
            original==candidate.candidate_bytes or len(original)>MAX_FILE or len(candidate.candidate_bytes)>MAX_FILE):
        raise ExchangeError('CANDIDATE_OR_PREIMAGE_INVALID')
    events=[]
    with tempfile.TemporaryDirectory(prefix='hadc-exchange-fixture-') as directory:
        root=Path(directory)
        # No source file paths or raw data in the result; journal stays within
        # the isolated rehearsal directory and is destroyed with the fixture.
        name='fixture.yaml'
        (root/name).write_bytes(original)
        (root/name).chmod(0o600)
        log=root/'journal.jsonl'
        def record(code):
            with log.open('a',encoding='ascii') as f:
                f.write(code+'\n');f.flush();os.fsync(f.fileno())
            events.append(code)
        parent=os.open(root,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
        try:
            try:
                result=_fixture_exchange(parent,name,original,candidate.candidate_bytes,record,_before_exchange)
            except (OSError,ExchangeError):
                record('FIXTURE_HOLD_NO_RETRY')
                result={'status':'MANUAL_HOLD','candidate_exact':False,'displaced_preserved':None}
        finally: os.close(parent)
        result.update(schema='hadc.file-exchange-rehearsal.v1',events=events,
            original_sha256=digest(original),candidate_sha256=digest(candidate.candidate_bytes),
            ha_write_performed=False,ha_activation_verified=False,write_authorized=False,
            rollback_authorized=False,automatic_retry_authorized=False,
            actual_ha_filesystem_exchange_verified=False)
        return result
