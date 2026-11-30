"""Signed, durable multi-file transaction rehearsal, strictly offline.

Only a fresh private synthetic workspace can be mutated by the public runner.
The journal can be reopened for diagnosis, never for automatic execution.
This does NOT qualify an HA mount, backup, key enrolment, loader or activation.
No endpoints, permissions, or production write capability are added.
"""
from __future__ import annotations

import json
import os
import sqlite3
import stat
import tempfile
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from .file_candidate_review import Candidate, digest, HEX
from .file_exchange_rehearsal import _fixture_exchange, _read_at, ExchangeError
from .file_revision_vault import source_id, CHECKPOINT, NONCE, MAX_TTL
from .source_graph_review import MAX_FILE

REVIEW_DOMAIN = b'HADC-OFFLINE-BUNDLE-REVIEW-V1\n'
EXECUTE_DOMAIN = b'HADC-OFFLINE-BUNDLE-EXECUTE-V1\n'
PLAN_KEYS = {'schema','kind','target_sha256','proposal_sha256','source_graph_sha256',
             'checkpoint_id','checkpoint_sha256','parent_sha256','key_sha256','nonce',
             'expires_unix','operations'}
OP_KEYS = {'source_id_sha256','original_sha256','candidate_sha256','depends_on'}

class TransactionError(Exception):
    pass


def require(condition, code):
    if not condition:
        raise TransactionError(code)


def hash_ok(value):
    return type(value) is str and HEX.fullmatch(value) is not None


def canonical_plan(plan):
    require(type(plan) is dict and set(plan)==PLAN_KEYS and
            plan['schema']=='hadc.offline-file-transaction.v1' and plan['kind'] in ('APPLY','RESTORE'),
            'PLAN_SCHEMA_INVALID')
    require(all(hash_ok(plan[k]) for k in ('target_sha256','proposal_sha256','source_graph_sha256',
            'checkpoint_sha256','parent_sha256','key_sha256')), 'PLAN_HASH_INVALID')
    require(type(plan['checkpoint_id']) is str and CHECKPOINT.fullmatch(plan['checkpoint_id']) and
            type(plan['nonce']) is str and NONCE.fullmatch(plan['nonce']) and
            type(plan['expires_unix']) is int and 0<=plan['expires_unix']<2**63,
            'PLAN_FIELD_INVALID')
    ops=plan['operations']
    require(type(ops) is list and 1<=len(ops)<=8,'OPERATION_COUNT_INVALID')
    seen=set()
    for op in ops:
        require(type(op) is dict and set(op)==OP_KEYS and
            all(hash_ok(op[k]) for k in ('source_id_sha256','original_sha256','candidate_sha256')),
            'OPERATION_INVALID')
        ident=op['source_id_sha256']; deps=op['depends_on']
        require(ident not in seen and op['original_sha256']!=op['candidate_sha256'], 'DUPLICATE_OR_NO_CHANGE')
        require(type(deps) is list and all(hash_ok(d) for d in deps) and
                len(set(deps))==len(deps) and set(deps)<=seen,'DEPENDENCY_ORDER_INVALID')
        seen.add(ident)
    return json.dumps(plan,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')


def verify(plan, review_signature, execution_signature, trusted_spki):
    raw=canonical_plan(plan)
    require(type(trusted_spki) is bytes and digest(trusted_spki)==plan['key_sha256'],'KEY_MISMATCH')
    require(all(type(s) is bytes and len(s)==64 for s in (review_signature,execution_signature)), 'SIGNATURE_FORMAT_INVALID')
    try:
        key=serialization.load_der_public_key(trusted_spki)
        require(isinstance(key,ec.EllipticCurvePublicKey) and isinstance(key.curve,ec.SECP256R1),'KEY_NOT_P256')
        for prefix,sig in ((REVIEW_DOMAIN,review_signature),(EXECUTE_DOMAIN,execution_signature)):
            der=encode_dss_signature(int.from_bytes(sig[:32],'big'),int.from_bytes(sig[32:],'big'))
            key.verify(der,prefix+raw,ec.ECDSA(hashes.SHA256()))
    except (ValueError,TypeError,InvalidSignature):
        raise TransactionError('SIGNATURE_INVALID') from None
    now=int(time.time())
    require(now<plan['expires_unix']<=now+MAX_TTL,'PLAN_EXPIRED_OR_TOO_FAR')
    return raw


class _Connection(sqlite3.Connection):
    def __exit__(self,*args):
        try:return super().__exit__(*args)
        finally:self.close()


class RehearsalJournal:
    """Owner-only SQLite journal. Public reopen supports read-only reports only."""
    def __init__(self, private_root:Path):
        self.root=private_root
        self.root.mkdir(mode=0o700,exist_ok=True)
        self.path=self.root/'transactions.sqlite3'
        self._check_dir()
        try:
            fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600);os.close(fd)
        except FileExistsError:pass
        with self._db() as db:
            db.executescript('''CREATE TABLE IF NOT EXISTS plans(
                id TEXT PRIMARY KEY, nonce TEXT UNIQUE NOT NULL, payload BLOB NOT NULL,
                review BLOB NOT NULL, approval BLOB NOT NULL, status TEXT NOT NULL, fault_code TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS operations(
                plan TEXT NOT NULL, position INTEGER NOT NULL, source TEXT NOT NULL,
                original BLOB NOT NULL, candidate BLOB NOT NULL, mode INTEGER NOT NULL,
                uid INTEGER NOT NULL, gid INTEGER NOT NULL, status TEXT NOT NULL,
                PRIMARY KEY(plan,position));
                CREATE TABLE IF NOT EXISTS events(
                seq INTEGER PRIMARY KEY, plan TEXT NOT NULL, position INTEGER NOT NULL,
                event TEXT NOT NULL, created_unix INTEGER NOT NULL);''')
    def _check_dir(self):
        s=self.root.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077,'JOURNAL_DIRECTORY_UNSAFE')
    def _db(self):
        self._check_dir();s=self.path.lstat()
        require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.geteuid() and not s.st_mode&0o077,'JOURNAL_FILE_UNSAFE')
        db=sqlite3.connect(self.path,timeout=5,isolation_level='IMMEDIATE',factory=_Connection)
        db.execute('PRAGMA journal_mode=DELETE');db.execute('PRAGMA synchronous=FULL')
        return db
    @staticmethod
    def _event(db,plan,pos,event):
        db.execute('INSERT INTO events(plan,position,event,created_unix) VALUES(?,?,?,?)',(plan,pos,event,int(time.time())))
    def _reserve(self,ident,raw,review,approval,plan,rows):
        try:
            with self._db() as db:
                db.execute('BEGIN IMMEDIATE')
                latest=db.execute('SELECT id,status FROM plans ORDER BY rowid DESC LIMIT 1').fetchone()
                require(latest is None or latest[1]=='FIXTURE_VERIFIED','PERSISTENT_TRANSACTION_HOLD')
                require((latest is None and plan['kind']=='APPLY') or
                        (latest is not None and plan['kind']=='RESTORE' and latest[0]==plan['parent_sha256']),
                        'PERSISTENT_PARENT_MISMATCH')
                db.execute('INSERT INTO plans VALUES(?,?,?,?,?,?,?)',(ident,plan['nonce'],raw,review,approval,'RESERVED','NONE'))
                for i,(source,original,candidate,meta) in enumerate(rows):
                    db.execute('INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?)',(ident,i,source,original,candidate,
                        stat.S_IMODE(meta.st_mode),meta.st_uid,meta.st_gid,'PENDING'))
                self._event(db,ident,-1,'RESERVATION_COMMITTED')
        except sqlite3.IntegrityError:raise TransactionError('PLAN_OR_NONCE_REUSED') from None
    def _start(self,ident):
        with self._db() as db:
            require(db.execute("UPDATE plans SET status='RUNNING' WHERE id=? AND status='RESERVED'",(ident,)).rowcount==1,'PLAN_NOT_STARTABLE')
            self._event(db,ident,-1,'TRANSACTION_STARTED')
    def _record(self,ident,pos,event):
        with self._db() as db:
            require(db.execute('SELECT status FROM plans WHERE id=?',(ident,)).fetchone()==('RUNNING',),'TRANSACTION_NOT_RUNNING')
            if event=='EXCHANGE_DISPATCH_INTENT':
                require(db.execute("UPDATE operations SET status='DISPATCHED' WHERE plan=? AND position=? AND status='PENDING'",(ident,pos)).rowcount==1,'DISPATCH_ALREADY_RECORDED')
            elif event=='EXCHANGE_BYTES_VERIFIED':
                require(db.execute("UPDATE operations SET status='VERIFIED' WHERE plan=? AND position=? AND status='DISPATCHED'",(ident,pos)).rowcount==1,'DISPATCH_NOT_RECORDED')
            self._event(db,ident,pos,event)
    def _finish(self,ident,status,fault_code='NONE'):
        require(status in ('FIXTURE_VERIFIED','MANUAL_HOLD'),'FINISH_STATUS_INVALID')
        with self._db() as db:
            if status=='FIXTURE_VERIFIED':
                require(db.execute("SELECT COUNT(*) FROM operations WHERE plan=? AND status!='VERIFIED'",(ident,)).fetchone()[0]==0,'UNVERIFIED_OPERATION')
            require(db.execute("UPDATE plans SET status=?,fault_code=? WHERE id=? AND status='RUNNING'",(status,fault_code,ident)).rowcount==1,'TRANSACTION_NOT_RUNNING')
            self._event(db,ident,-1,status)
    def _stored(self,ident):
        require(hash_ok(ident),'PLAN_HASH_INVALID')
        with self._db() as db:
            plan=db.execute('SELECT payload,review,approval,status,fault_code FROM plans WHERE id=?',(ident,)).fetchone()
            require(plan is not None,'PLAN_NOT_FOUND')
            rows=db.execute('SELECT source,original,candidate,mode,uid,gid,status FROM operations WHERE plan=? ORDER BY position',(ident,)).fetchall()
        return plan,rows
    def report(self,ident):
        require(hash_ok(ident),'PLAN_HASH_INVALID')
        with self._db() as db:
            db.execute('BEGIN')
            plan=db.execute('SELECT payload,review,approval,status,fault_code FROM plans WHERE id=?',(ident,)).fetchone()
            require(plan is not None,'PLAN_NOT_FOUND')
            rows=db.execute('SELECT source,original,candidate,mode,uid,gid,status FROM operations WHERE plan=? ORDER BY position',(ident,)).fetchall()
            events=db.execute('SELECT position,event,created_unix FROM events WHERE plan=? ORDER BY seq',(ident,)).fetchall()
        # A process dying after dispatch leaves RUNNING forever. No inference
        # that a write did/did not happen; no automatic recovery path.
        status=plan[3]
        try:
            body=json.loads(plan[0]);raw=canonical_plan(body)
            intact=(raw==plan[0] and digest(EXECUTE_DOMAIN+raw)==ident and
                len(rows)==len(body['operations']) and all(r[0]==op['source_id_sha256'] and
                    digest(r[1])==op['original_sha256'] and digest(r[2])==op['candidate_sha256']
                    for r,op in zip(rows,body['operations'])) and
                status in ('RESERVED','RUNNING','MANUAL_HOLD','FIXTURE_VERIFIED') and
                all(r[6] in ('PENDING','DISPATCHED','VERIFIED') for r in rows) and
                (status!='FIXTURE_VERIFIED' or all(r[6]=='VERIFIED' for r in rows)))
        except (ValueError,TypeError,TransactionError):intact=False
        require(intact,'JOURNAL_PAYLOAD_INTEGRITY_FAILED')
        return {'schema':'hadc.offline-file-transaction-report.v1','plan_sha256':ident,
            'status':'MANUAL_HOLD' if status=='RUNNING' else status,
            'journal_status':status,'fault_code':'UNCONFIRMED_AFTER_START' if status=='RUNNING' else plan[4],
            'fixture_may_have_changed':any(r[6] in ('DISPATCHED','VERIFIED') for r in rows),'operations':[{'source_id_sha256':r[0],
            'original_sha256':digest(r[1]),'candidate_sha256':digest(r[2]),'status':r[6]} for r in rows],
            'events':[{'position':p,'event':e,'created_unix':t} for p,e,t in events],
            'journal_payload_hashes_match':True,'journal_signatures_reverified':False,
            'ha_write_performed':False,'ha_activation_verified':False,'full_backup_verified':False,
            'write_authorized':False,'rollback_authorized':False,'automatic_retry_authorized':False}


class OfflineTransaction:
    """The caller supplies bytes, never an actual HA config directory/path."""
    def __init__(self, pairs:tuple[tuple[Candidate,bytes],...], trusted_spki:bytes,
                 target:str, proposal:str, graph:str, checkpoint_id:str, checkpoint_hash:str, parent:str):
        require(1<=len(pairs)<=8 and all(hash_ok(x) for x in (target,proposal,graph,checkpoint_hash,parent)), 'FIXTURE_CONTEXT_INVALID')
        self._temp=tempfile.TemporaryDirectory(prefix='hadc-offline-transaction-')
        self.root=Path(self._temp.name);self.journal=RehearsalJournal(self.root/'journal')
        self._fixture=self.root/'fixture';self._fixture.mkdir(mode=0o700)
        self._trusted=trusted_spki; self._context=(target,proposal,graph,checkpoint_id,checkpoint_hash)
        self._parent=parent;self._pairs={};self._last=None;self._held=False
        try:
            for c,original in pairs:
                ident=source_id(c)
                require(ident not in self._pairs and type(original) is bytes and
                    0<len(original)<=MAX_FILE and 0<len(c.candidate_bytes)<=MAX_FILE and
                    digest(original)==c.binding.original_sha256 and original!=c.candidate_bytes,'FIXTURE_CANDIDATE_INVALID')
                self._pairs[ident]=(original,c.candidate_bytes)
                with (self._fixture/ident).open('xb') as f:f.write(original)
                (self._fixture/ident).chmod(0o600)
        except BaseException:
            self.close();raise
    def close(self):self._temp.cleanup()
    def __enter__(self):return self
    def __exit__(self,*args):self.close()
    def execute(self,plan,review,approval,*,_before_exchange=None):
        require(not self._held,'PREVIOUS_TRANSACTION_HOLD')
        raw=verify(plan,review,approval,self._trusted)
        require(tuple(plan[k] for k in ('target_sha256','proposal_sha256','source_graph_sha256','checkpoint_id','checkpoint_sha256'))==self._context,'CONTEXT_BINDING_MISMATCH')
        require(plan['parent_sha256']==self._parent,'PARENT_REVISION_MISMATCH')
        ident=digest(EXECUTE_DOMAIN+raw)
        pairs=self._pairs
        ops=plan['operations']; ids=[o['source_id_sha256'] for o in ops]
        require(set(ids)==set(pairs),'OPERATION_SCOPE_MISMATCH')
        if plan['kind']=='RESTORE':
            require(self._last is not None,'NO_VERIFIED_PARENT')
            previous,stored=self.journal._stored(self._last)
            prior=json.loads(previous[0]);require(previous[3]=='FIXTURE_VERIFIED' and prior['kind']=='APPLY','NO_VERIFIED_APPLY_PARENT')
            require(ids==[r[0] for r in reversed(stored)],'RESTORE_ORDER_INVALID')
            # Restore reverses the verified dependency edges, not merely the list.
            reversed_deps={x:[] for x in ids}
            for op in prior['operations']:
                for dep in op['depends_on']:reversed_deps[dep].append(op['source_id_sha256'])
            require(all(set(op['depends_on'])==set(reversed_deps[op['source_id_sha256']]) for op in ops),'RESTORE_DEPENDENCY_MISMATCH')
            require(all((r[1],r[2])==pairs[r[0]] for r in stored),'PREIMAGE_INTEGRITY_FAILED')
            pairs={r[0]:(r[2],r[1]) for r in stored}
        else:require(self._last is None,'APPLY_ALREADY_EXECUTED')
        parent=os.open(self._fixture,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
        try:
            rows=[]
            for op in ops:
                source=op['source_id_sha256'];original,candidate=pairs[source]
                require(digest(original)==op['original_sha256'] and digest(candidate)==op['candidate_sha256'],'OPERATION_HASH_MISMATCH')
                current,meta=_read_at(parent,source)
                require(current==original and stat.S_IMODE(meta.st_mode)==0o600 and meta.st_uid==os.geteuid() and meta.st_gid==os.getegid(),'SOURCE_DRIFT_OR_METADATA_CHANGED')
                rows.append((source,original,candidate,meta))
            # All exact preimages and both signatures committed before any exchange.
            self.journal._reserve(ident,raw,review,approval,plan,rows)
            self.journal._start(ident)
            self._held=True  # any unexpected exception leaves the runner held
            try:
                for pos,(source,original,candidate,meta) in enumerate(rows):
                    require(int(time.time())<plan['expires_unix'],'PLAN_EXPIRED_DURING_TRANSACTION')
                    current,m=_read_at(parent,source)
                    require(current==original and (m.st_dev,m.st_ino,m.st_ctime_ns,m.st_mtime_ns,m.st_mode,m.st_uid,m.st_gid)==
                        (meta.st_dev,meta.st_ino,meta.st_ctime_ns,meta.st_mtime_ns,meta.st_mode,meta.st_uid,meta.st_gid),'SOURCE_DRIFT_BEFORE_DISPATCH')
                    def record(event):self.journal._record(ident,pos,event)
                    def fault(fd,name):
                        if _before_exchange is not None:_before_exchange(pos,fd,name)
                    result=_fixture_exchange(parent,source,original,candidate,record,fault)
                    if result['status']!='FIXTURE_BYTES_VERIFIED':raise TransactionError('EXCHANGE_CONFLICT_HOLD')
                # Re-read the complete bundle twice, not just individual files.
                for _ in range(2):
                    for source,_,candidate,meta in rows:
                        observed,m=_read_at(parent,source)
                        require(observed==candidate and stat.S_IMODE(m.st_mode)==stat.S_IMODE(meta.st_mode) and
                            (m.st_uid,m.st_gid)==(meta.st_uid,meta.st_gid),'FINAL_BUNDLE_DRIFT')
                self.journal._finish(ident,'FIXTURE_VERIFIED')
            except (OSError,ExchangeError,TransactionError) as exc:
                self.journal._finish(ident,'MANUAL_HOLD', 'FILESYSTEM_OPERATION_FAILED' if isinstance(exc,OSError) else str(exc))
                return self.journal.report(ident)
            self._parent=ident;self._last=ident;self._held=False
            return self.journal.report(ident)
        finally:os.close(parent)
