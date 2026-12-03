"""Source-bound changes for a controlled HA configuration directory.

Shared by the Core qualification runner and the enrolled generic broker.
The host must supply the independently trusted config descriptor/key and enforce
an exclusive maintenance period. Never accept these from a change package.
"""
from contextlib import closing, ExitStack
from datetime import datetime
import json
import os
import secrets
import sqlite3
import stat
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from .file_checkpoint import Journal, utc, backup_scope
from .file_bundle_review import canonical, prepare, hash_ok
from .file_candidate_review import CandidateError, digest, _read, image_hash, assert_absent, CREATE_TEMPLATE_PATH
from .file_exchange_rehearsal import _exchange, _read_at, _move_absent
from .file_revision_vault import source_id
from .source_content_review import graph_sha256
from .source_graph_review import DIR_FLAGS, components, discover, open_dir

REVIEW = b"HADC-FILE-SCOPE-REVIEW-1\n"
EXECUTE = b"HADC-FILE-SCOPE-EXECUTE-1\n"

def need(value, code):
    if not value:
        raise CandidateError(code)

def identity(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid, st.st_nlink,
            st.st_mtime_ns, st.st_ctime_ns)

def file_properties(root, path):
    with ExitStack() as handles:
        base=os.open(root,DIR_FLAGS);handles.callback(os.close,base)
        parts=components(path)
        parent=open_dir(base,"/".join(parts[:-1]));handles.callback(os.close,parent)
        fd=os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent);handles.callback(os.close,fd)
        meta=os.fstat(fd)
        need(stat.S_ISREG(meta.st_mode) and meta.st_nlink==1 and not os.listxattr(fd),
             "REVISION_FILE_ATTRIBUTES_UNSUPPORTED")
        return [meta.st_uid,meta.st_gid,stat.S_IMODE(meta.st_mode)]


def presence(rows):
    return [['ABSENT' if row[3] is None else 'PRESENT','ABSENT' if row[4] is None else 'PRESENT'] for row in rows]


def plan_images_match(plan, rows):
    states=presence(rows)
    changed=any('ABSENT' in row for row in states)
    return (plan.get('presence')==states if changed else 'presence' not in plan) and (
        not changed or plan.get('schema')=='hadc.scoped-revision.v2' and 1<=len(rows)<=8 and
        all((row[3] is not None and row[4] is not None) or
            (row[2]=='TEMPLATE' and CREATE_TEMPLATE_PATH.fullmatch(row[1]) and
             (row[3] is None)!=(row[4] is None)) for row in rows)) and (
        [[row[0],image_hash(row[0],row[3]),image_hash(row[0],row[4])] for row in rows]==plan['files'])


def creation_properties(root,path):
    with ExitStack() as stack:
        fd=os.open(root,DIR_FLAGS);stack.callback(os.close,fd)
        parts=components(path);parent=open_dir(fd,'/'.join(parts[:-1]));stack.callback(os.close,parent)
        assert_absent(parent,parts[-1])
        st=os.fstat(parent)
        # New files contain only screened non-secret configuration; keep
        # mode restrictive and refuse unqualified ownership/group changes.
        need(st.st_uid==os.geteuid(),'CREATE_PARENT_OWNER_UNSUPPORTED')
        return [os.geteuid(),st.st_gid,0o640]


def unchanged_context(before, after, expected, presence_changes=None):
    """Only the selected file lengths, hashes and parse status may change."""
    changes=presence_changes or {}
    def projection(graph):
        rows=[]
        for row in graph['files']:
            if row['path'] in changes:continue
            rows.append({k:v for k,v in row.items() if row['path'] not in expected or k not in {'size_bytes','sha256','syntax'}})
        return {**graph,'files':rows,'includes':[e for e in graph['includes'] if e['to'] not in changes]}
    for path,creating in changes.items():
        full=after if creating else before
        empty=before if creating else after
        entries=[r for r in full['files'] if r['path']==path]
        edges=[e for e in full['includes'] if e['to']==path]
        if (len(entries)!=1 or entries[0]['scopes']!=['TEMPLATE'] or
                len(edges)!=1 or edges[0]['from']!='configuration.yaml' or
                edges[0]['tag']!='!include_dir_merge_list' or edges[0]['scope_candidate']!='TEMPLATE' or
                any(r['path']==path for r in empty['files']) or any(e['to']==path for e in empty['includes'])):return False
    return (projection(before)==projection(after) and
            {r['path']:r['sha256'] for r in after['files'] if r['path'] in expected}==
            {path:value for path,value in expected.items() if value is not None})

def signature(key, prefix, wire, sig):
    need(isinstance(sig, bytes) and len(sig)==64, "REVISION_SIGNATURE_INVALID")
    try:
        r, s = int.from_bytes(sig[:32],"big"),int.from_bytes(sig[32:],"big")
        key.verify(encode_dss_signature(r,s), prefix+wire, ec.ECDSA(hashes.SHA256()))
    except (ValueError, InvalidSignature):
        raise CandidateError("REVISION_SIGNATURE_INVALID") from None


class ScopedRevision:
    def __init__(self, config_root, data_root, target, trusted_spki, *, file_policy=None, independent_sources=False):
        # The production broker negotiates the lineage contract with Desktop
        # and refuses changes to the mode of an existing target ledger.
        self.independent_sources = independent_sources
        self.file_policy = file_policy
        self.root, self.target, self.storage = config_root, target, data_root
        need(hash_ok(target), "REVISION_TARGET_INVALID")
        self.key = serialization.load_der_public_key(trusted_spki)
        need(isinstance(self.key,ec.EllipticCurvePublicKey) and isinstance(self.key.curve,ec.SECP256R1),
             "REVISION_KEY_INVALID")
        self.key_hash = digest(trusted_spki)
        self.journal = Journal(data_root)
        with closing(self.journal.connect()) as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS revisions(
              id TEXT PRIMARY KEY, nonce TEXT UNIQUE, target TEXT, parent TEXT, plan BLOB, first_sig BLOB,
              second_sig BLOB, status TEXT, post_graph TEXT, fault TEXT);
            CREATE TABLE IF NOT EXISTS revision_files(revision TEXT, pos INTEGER, source TEXT, path TEXT, scope TEXT,
              previous BLOB, desired BLOB, stage TEXT, status TEXT, PRIMARY KEY(revision,pos));
            CREATE TABLE IF NOT EXISTS revision_events(revision TEXT, at TEXT, step TEXT, position INTEGER);
            CREATE UNIQUE INDEX IF NOT EXISTS active_revision ON revisions(target)
              WHERE status IN ('RESERVED','RUNNING','MANUAL_HOLD');
            """)

    def _head(self, db):
        return db.execute("SELECT id,post_graph FROM revisions WHERE target=? AND status='FILES_VERIFIED' ORDER BY rowid DESC LIMIT 1",
                          (self.target,)).fetchone()

    @staticmethod
    def source_scope(ids):
        ids = sorted(ids)
        need(1 <= len(ids) <= 8 and len(set(ids)) == len(ids) and all(hash_ok(v) for v in ids),
             "REVISION_SOURCE_SCOPE_INVALID")
        return digest(canonical(ids))

    def _mode_guard(self, db):
        # Never reinterpret a pre-existing global chain or downgrade a scoped
        # chain. No migration of legacy ownership is implied by a new plan.
        expected = "hadc.scoped-revision.v2" if self.independent_sources else "hadc.scoped-revision.v1"
        need(not db.execute("SELECT 1 FROM revisions WHERE target=? AND "
                            "(json_extract(plan,'$.schema') IS NULL OR json_extract(plan,'$.schema')!=?)",
                            (self.target, expected)).fetchone(), "REVISION_LINEAGE_MODE_CHANGED")

    def _source_head(self, db, ids):
        # Reconstruct the verified chain from the signed plans, rather than
        # trusting a mutable per-source index. Refuse partial overlaps, even if
        # an earlier group was restored. Keep a single global write exclusion.
        wanted = set(ids)
        cohort = self.source_scope(ids)
        revisions = db.execute(
            "SELECT id,post_graph,plan,first_sig,second_sig,status,parent FROM revisions "
            "WHERE target=? ORDER BY rowid LIMIT 4097",(self.target,)).fetchall()
        need(len(revisions)<=4096,"REVISION_LINEAGE_LIMIT")
        heads = {}; owners = {}; installed = {}
        for revision, post_graph, wire, first, second, status, parent in revisions:
            signature(self.key,REVIEW,wire,first);signature(self.key,EXECUTE,wire,second)
            plan=json.loads(wire)
            need(digest(EXECUTE+wire)==revision and plan.get("target")==self.target and
                 plan.get("schema")=="hadc.scoped-revision.v2" and status=="FILES_VERIFIED" and hash_ok(post_graph),
                 "REVISION_LINEAGE_INTEGRITY_FAILED")
            ops=db.execute("SELECT source,path,scope,previous,desired,status FROM revision_files "
                           "WHERE revision=? ORDER BY pos",(revision,)).fetchall()
            sources=[source for source,*_ in ops]
            scope_id=self.source_scope(sources)
            need(plan_images_match(plan,[row[:5] for row in ops]) and
                 all(digest((scope+"\n"+path).encode())==source and state=="VERIFIED" for source,path,scope,_,_,state in ops) and
                 plan.get("source_scope")==scope_id and parent==plan.get("parent") and
                 parent==(heads[scope_id][0] if scope_id in heads else "0"*64),
                 "REVISION_LINEAGE_INTEGRITY_FAILED")
            need(all(owners.get(source,scope_id)==scope_id for source in sources),"REVISION_SOURCE_SCOPE_OVERLAP")
            if scope_id in installed:
                need({source:before for source,before,_ in plan["files"]}==installed[scope_id],
                     "REVISION_LINEAGE_INTEGRITY_FAILED")
            for source in sources: owners[source]=scope_id
            heads[scope_id]=(revision,post_graph)
            installed[scope_id]={source:after for source,_,after in plan["files"]}
        need(all(owners.get(source,cohort)==cohort for source in wanted),"REVISION_SOURCE_SCOPE_OVERLAP")
        return heads.get(cohort)

    def restore_sources(self, revision, proposal):
        """Read the current verified head and compare every selected source before making a new backup."""
        need(hash_ok(revision), "REVISION_ID_INVALID")
        self.report(revision)
        with closing(self.journal.connect()) as db:
            self._mode_guard(db)
            global_head = self._head(db)
            head = global_head
            need(not db.execute("SELECT 1 FROM revisions WHERE target=? AND status!='FILES_VERIFIED'",
                                (self.target,)).fetchone(), "REVISION_PRIOR_OUTCOME_HELD")
            previous = json.loads(db.execute("SELECT plan FROM revisions WHERE id=?", (revision,)).fetchone()[0])
            need(previous["kind"] == "APPLY" and previous["proposal"] == digest(canonical(proposal)),
                 "REVISION_RECOVERY_PARENT_MISMATCH")
            rows = db.execute("SELECT source,path,scope,desired,previous FROM revision_files "
                              "WHERE revision=? ORDER BY pos DESC", (revision,)).fetchall()
            if self.independent_sources:
                head=self._source_head(db,[row[0] for row in rows])
            need(head and head[0] == revision, "REVISION_RECOVERY_PARENT_MISMATCH")
        graph = graph_sha256(discover(self.root))
        need(global_head is not None and graph == global_head[1], "REVISION_RECOVERY_SOURCE_DRIFT")
        if self.independent_sources:
            # Current bytes are independently checked even if another cohort
            # has advanced the global graph since the selected revision.
            with ExitStack() as stack:
                fd=os.open(self.root,DIR_FLAGS);stack.callback(os.close,fd)
                for _,path,_,current,_ in rows:
                    parts=components(path)
                    parent=open_dir(fd,"/".join(parts[:-1]));stack.callback(os.close,parent)
                    actual,_=_read_at(parent,parts[-1])
                    need(actual==current,"REVISION_RECOVERY_SOURCE_DRIFT")
        need([file_properties(self.root,row[1]) for row in rows] == list(reversed(previous["metadata"])),
             "REVISION_ORIGINAL_METADATA_DRIFT")
        return graph, rows, previous

    def restore_checkpoint(self, request, revision, proposal, password, client, paired):
        graph, rows, previous = self.restore_sources(revision, proposal)
        need(hash_ok(request) and request != previous["checkpoint"], "REVISION_FRESH_RECOVERY_BACKUP_REQUIRED")
        binding = {"request": request, "target": self.target, "proposal": previous["proposal"], "graph": graph,
                   "kind": "RESTORE", "parent": revision}
        files = [{"source_id_sha256": source, "original_sha256": image_hash(source,current), "candidate_sha256": image_hash(source,old)}
                 for source, path, scope, current, old in rows]
        originals = {row[1]:row[3] for row in rows}
        return backup_scope(self.root, self.storage, client, password, binding, files, originals, paired,
                            lambda: self.restore_sources(revision,proposal)[0] == graph)

    def plan(self, checkpoint, proposal, kind, context=None):
        """Construct from server-journaled backup proof and current source bytes."""
        need(kind in ("APPLY","RESTORE") and hash_ok(checkpoint), "REVISION_ARGUMENT_INVALID")
        with closing(self.journal.connect()) as db:
            need(not db.execute("SELECT 1 FROM revisions WHERE target=? AND status!='FILES_VERIFIED'",(self.target,)).fetchone(),
                 "REVISION_PRIOR_OUTCOME_HELD")
            cp=db.execute("SELECT receipt FROM checkpoints WHERE request=? AND target=? AND status='ENCRYPTED_PREIMAGES_MATCH'",
                          (checkpoint,self.target)).fetchone()
            need(cp is not None,"REVISION_CHECKPOINT_MISSING")
            receipt=json.loads(cp[0])
            need(receipt['proposal']==digest(canonical(proposal)) and receipt['target']==self.target and receipt["request"]==checkpoint,
                 "REVISION_CHECKPOINT_BINDING_INVALID")
            self._mode_guard(db)
            global_head=self._head(db)
            head=global_head
            need(0 <= time.time()-datetime.fromisoformat(receipt["checked_at"]).timestamp() <= 3600,
                 "REVISION_CHECKPOINT_STALE")
            if kind=="APPLY":
                need("kind" not in receipt, "REVISION_FORWARD_BACKUP_REQUIRED")
                need(self.file_policy is not None,"REVISION_POLICY_REQUIRED")
                self.file_policy(self.root,proposal,self.target)
                b=prepare(self.root,proposal,self.target)
                by_id={source_id(c):c for c in b.candidates}
                need(receipt["graph"]==b.graph_sha256 and len(receipt["files"])==len(by_id) and
                     {f["source_id_sha256"] for f in receipt["files"]}==set(by_id),"REVISION_CHECKPOINT_CONTENT_MISMATCH")
                entries=[(f['source_id_sha256'], by_id[f['source_id_sha256']].binding.relative_path,
                          by_id[f['source_id_sha256']].binding.scope,_read(self.root, by_id[f['source_id_sha256']].binding),
                          by_id[f['source_id_sha256']].candidate_bytes) for f in receipt["files"]]
                need(all(image_hash(row[0],row[3])==f['original_sha256'] and image_hash(row[0],row[4])==f['candidate_sha256']
                         for row,f in zip(entries,receipt['files'],strict=True)), 'REVISION_CHECKPOINT_CONTENT_MISMATCH')
                need(all(row[3] is not None for row in entries) or self.independent_sources,
                     'CREATE_REQUIRES_SCOPED_EXTENDED_ADAPTER')
                # YAML first. The Pyscript file is last because HA may load it immediately.
                entries.sort(key=lambda row:(row[2]=="PYSCRIPT_CANDIDATE",row[0]))
                graph=b.graph_sha256
                if self.independent_sources:
                    head=self._source_head(db,[row[0] for row in entries])
                    # No unaccounted global drift; no adoption of unrelated
                    # sources from an overlapping older group.
                    need(global_head is None or graph==global_head[1],"REVISION_SOURCE_GRAPH_DRIFT")
                    if head:
                        prior=json.loads(db.execute("SELECT plan FROM revisions WHERE id=?",(head[0],)).fetchone()[0])
                        need({row[0]:image_hash(row[0],row[3]) for row in entries}=={source:new for source,_,new in prior["files"]},
                             "REVISION_SOURCE_LINEAGE_DRIFT")
            else:
                if self.independent_sources:
                    parent=receipt.get("parent")
                    need(hash_ok(parent),"REVISION_PARENT_MISSING")
                    ids=[row[0] for row in db.execute("SELECT source FROM revision_files WHERE revision=?",(parent,))]
                    head=self._source_head(db,ids)
                    need(head and head[0]==parent,"REVISION_RECOVERY_PARENT_MISMATCH")
                need(head is not None,"REVISION_PARENT_MISSING")
                graph, entries, previous = self.restore_sources(head[0], proposal)
                need(receipt.get("kind") == "RESTORE" and receipt.get("parent") == head[0] and
                     previous["checkpoint"] != checkpoint and receipt["graph"] == graph and
                     receipt["files"] == [{"source_id_sha256": row[0], "original_sha256": image_hash(row[0],row[3]),
                                          "candidate_sha256": image_hash(row[0],row[4])} for row in entries],
                     "REVISION_FRESH_RECOVERY_BACKUP_REQUIRED")
            need(not db.execute("SELECT 1 FROM revisions WHERE target=? AND json_extract(plan,'$.checkpoint')=?",
                                (self.target,checkpoint)).fetchone(), "REVISION_CHECKPOINT_CONSUMED")
        properties=[creation_properties(self.root,r[1]) if r[3] is None else file_properties(self.root,r[1]) for r in entries]
        changes=presence(entries)
        need(context is None or hash_ok(context), "REVISION_CONTEXT_INVALID")
        return ({"schema":"hadc.scoped-revision.v2" if self.independent_sources else "hadc.scoped-revision.v1",
                 **({"source_scope":self.source_scope([r[0] for r in entries])} if self.independent_sources else {}),**({"context":context} if context is not None else {}),"metadata":properties,"kind":kind,"nonce":secrets.token_hex(32),"expires":int(time.time())+240,
                 "key":self.key_hash,"target":self.target,"checkpoint":checkpoint,"archive":receipt["archive_sha256"],
                 "proposal":receipt["proposal"],"graph":graph,"parent":head[0] if head else "0"*64,
                 **({'presence':changes} if any('ABSENT' in row for row in changes) else {}),
                 "files":[[r[0],image_hash(r[0],r[3]),image_hash(r[0],r[4])] for r in entries]}, entries)

    def _event(self, db, revision, step, position=-1):
        db.execute("INSERT INTO revision_events VALUES(?,?,?,?)",(revision,utc(),step,position))

    def execute(self, signed, review_sig, apply_sig, proposal, *, before_exchange=None, context=None, authorized=None):
        need(isinstance(signed,dict) and hash_ok(signed.get("nonce")) and type(signed.get("expires")) is int and
             time.time()<signed["expires"]<=time.time()+300,"REVISION_INTENT_EXPIRED_OR_INVALID")
        need(authorized is None or authorized(), "REVISION_AUTHORITY_CHANGED")
        wire=canonical(signed)
        signature(self.key,REVIEW,wire,review_sig)
        signature(self.key,EXECUTE,wire,apply_sig)
        expected, rows=self.plan(signed["checkpoint"],proposal,signed["kind"],context)
        expected.update(nonce=signed["nonce"],expires=signed["expires"])
        need(canonical(expected)==wire,"REVISION_SIGNED_SCOPE_CHANGED")
        revision=digest(EXECUTE+wire)
        with ExitStack() as stack:
            db=stack.enter_context(closing(self.journal.connect()))
            root_fd=os.open(self.root,DIR_FLAGS)
            stack.callback(os.close,root_fd)
            locations=[]
            for source,path,scope,old,new in rows:
                parts=components(path)
                parent=open_dir(root_fd,"/".join(parts[:-1]))
                stack.callback(os.close,parent)
                if old is None:
                    assert_absent(parent,parts[-1]);st=None
                else:
                    actual,st=_read_at(parent,parts[-1])
                    need(actual==old and st.st_uid==os.geteuid() and not st.st_mode & 0o7000, 'REVISION_SOURCE_OR_METADATA_DRIFT')
                    fd=os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW,dir_fd=parent)
                    try: need(not os.listxattr(fd),'REVISION_XATTR_UNSUPPORTED')
                    finally: os.close(fd)
                locations.append((parent,parts[-1],st,'.hadc-stage-'+secrets.token_hex(20)))
            initial_graph=discover(self.root)
            need(graph_sha256(initial_graph)==signed["graph"],"REVISION_SOURCE_GRAPH_DRIFT")
            db.execute("BEGIN IMMEDIATE")
            try:
                self._mode_guard(db)
                need(not db.execute("SELECT 1 FROM revisions WHERE target=? AND status!='FILES_VERIFIED'",(self.target,)).fetchone(),
                     "REVISION_PRIOR_OUTCOME_HELD")
                global_head=self._head(db)
                head=self._source_head(db,[row[0] for row in rows]) if self.independent_sources else global_head
                if self.independent_sources:
                    need(global_head is None or signed["graph"]==global_head[1],"REVISION_SOURCE_GRAPH_DRIFT")
                need((head[0] if head else "0"*64)==signed["parent"],"REVISION_PARENT_CHANGED")
                need(not db.execute("SELECT 1 FROM revisions WHERE target=? AND json_extract(plan,'$.checkpoint')=?",
                                    (self.target,signed["checkpoint"])).fetchone(),"REVISION_CHECKPOINT_CONSUMED")
                db.execute("INSERT INTO revisions VALUES(?,?,?,?,?,?,?,'RESERVED',NULL,NULL)",
                           (revision,signed["nonce"],self.target,signed["parent"],wire,review_sig,apply_sig))
                for pos,(row,loc) in enumerate(zip(rows,locations,strict=True)):
                    db.execute("INSERT INTO revision_files VALUES(?,?,?,?,?,?,?,?,'PENDING')",(revision,pos,*row,loc[3]))
                self._event(db,revision,"PREIMAGES_AND_APPROVALS_COMMITTED")
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
            try:
                db.execute("UPDATE revisions SET status='RUNNING' WHERE id=?",(revision,))
                for pos,((source,path,scope,old,new),(parent,name,st,stage)) in enumerate(zip(rows,locations,strict=True)):
                    need(signed["expires"]>time.time() and os.path.samestat(os.stat(self.root,follow_symlinks=False),os.fstat(root_fd)),
                         "REVISION_CONTEXT_CHANGED")
                    def parent_matches():
                        check_fd=open_dir(root_fd,"/".join(components(path)[:-1]))
                        try:return os.path.samestat(os.fstat(parent),os.fstat(check_fd))
                        finally:os.close(check_fd)
                    meta=signed['metadata'][pos]
                    need(parent_matches() and (creation_properties(self.root,path) if old is None else file_properties(self.root,path))==meta,
                         'REVISION_DIRECTORY_OR_METADATA_CHANGED')
                    if new is not None:
                        fd=os.open(stage,os.O_WRONLY|os.O_NOFOLLOW|os.O_EXCL|os.O_CREAT,0o600,dir_fd=parent)
                        with os.fdopen(fd,'wb') as f:
                            f.write(new);f.flush()
                            need(os.fstat(fd).st_gid==meta[1] and os.fstat(fd).st_uid==meta[0],'REVISION_GROUP_CHANGED')
                            os.fchmod(fd,meta[2]);os.fsync(fd)
                        staged,new_st=_read_at(parent,stage)
                        need(staged==new,'REVISION_DRIFT_BEFORE_EXCHANGE')
                    else:
                        # RESTORE of CREATE: move the exact created file to a
                        # private staging name instead of blindly unlinking it.
                        assert_absent(parent,stage)
                    if old is None:assert_absent(parent,name)
                    else:
                        current,old_st=_read_at(parent,name)
                        need(current==old and identity(st)==identity(old_st),'REVISION_DRIFT_BEFORE_EXCHANGE')
                    need(parent_matches(),'REVISION_DRIFT_BEFORE_EXCHANGE')
                    os.fsync(parent)
                    db.execute("UPDATE revision_files SET status='DISPATCHED' WHERE revision=? AND pos=?",(revision,pos))
                    self._event(db,revision,'CREATE_INTENT' if old is None else 'REMOVE_CREATED_INTENT' if new is None else 'EXCHANGE_INTENT',pos)
                    if before_exchange:before_exchange(pos)
                    need(authorized is None or authorized(),'REVISION_AUTHORITY_CHANGED')
                    if old is None:_move_absent(parent,stage,name)
                    elif new is None:_move_absent(parent,name,stage)
                    else:_exchange(parent,name,stage)
                    os.fsync(parent)
                    if old is not None:
                        displaced,previous_st=_read_at(parent,stage)
                        need(displaced==old and os.path.samestat(previous_st,st),'REVISION_EXCHANGE_OUTCOME_CONFLICT')
                    else:assert_absent(parent,stage)
                    if new is None:assert_absent(parent,name)
                    else:
                        current,current_st=_read_at(parent,name)
                        need(current==new and os.path.samestat(current_st,new_st),'REVISION_EXCHANGE_OUTCOME_CONFLICT')
                    need(parent_matches(),'REVISION_EXCHANGE_OUTCOME_CONFLICT')
                    db.execute("UPDATE revision_files SET status='VERIFIED' WHERE revision=? AND pos=?",(revision,pos))
                    self._event(db,revision,'FILE_READBACK_VERIFIED',pos)
                    # The exact displaced image remains in the durable journal.
                    # On conflict do not delete any stage or retry.
                    if old is not None:os.unlink(stage,dir_fd=parent);os.fsync(parent)
                for _ in range(2):
                    for pos,(row,(parent,name,st,stage)) in enumerate(zip(rows,locations,strict=True)):
                        if row[4] is None:assert_absent(parent,name)
                        else:
                            val,meta=_read_at(parent,name)
                            need(val==row[4] and [meta.st_uid,meta.st_gid,stat.S_IMODE(meta.st_mode)]==signed['metadata'][pos],
                                 'REVISION_FINAL_READBACK_FAILED')
                final_graph=discover(self.root)
                presence_changes={r[1]:r[3] is None for r in rows if r[3] is None or r[4] is None}
                need(unchanged_context(initial_graph,final_graph,{r[1]:None if r[4] is None else digest(r[4]) for r in rows},presence_changes),
                     'REVISION_OTHER_SOURCE_CHANGED')
                need(authorized is None or authorized(), "REVISION_AUTHORITY_CHANGED")
                graph=graph_sha256(final_graph)
                self._event(db,revision,"ALL_FILE_BYTES_VERIFIED")
                db.execute("UPDATE revisions SET post_graph=?,status='FILES_VERIFIED' WHERE id=?",(graph,revision))
            except Exception as exc:
                fault=str(exc) if isinstance(exc,CandidateError) else "REVISION_IO_OR_JOURNAL_UNCERTAIN"
                db.execute("UPDATE revisions SET status='MANUAL_HOLD',fault=? WHERE id=?",(fault,revision))
                self._event(db,revision,"MANUAL_HOLD")
        return self.report(revision)

    def report(self, revision):
        need(hash_ok(revision),"REVISION_ID_INVALID")
        with closing(self.journal.connect()) as db:
            row=db.execute("SELECT plan,first_sig,second_sig,status,fault FROM revisions WHERE id=? AND target=?",(revision,self.target)).fetchone()
            need(row is not None,"REVISION_MISSING")
            wire,first,second,status,fault=row
            signature(self.key,REVIEW,wire,first);signature(self.key,EXECUTE,wire,second)
            plan=json.loads(wire)
            need(digest(EXECUTE+wire)==revision and plan["target"]==self.target,"REVISION_INTEGRITY_FAILED")
            ops=db.execute("SELECT source,previous,desired,status,path,scope FROM revision_files WHERE revision=? ORDER BY pos",(revision,)).fetchall()
            need(plan_images_match(plan,[(s,path,scope,o,n) for s,o,n,_,path,scope in ops]) and
                 all(digest((scope+"\n"+path).encode())==s for s,_,_,_,path,scope in ops),"REVISION_PREIMAGE_INTEGRITY_FAILED")
            if plan.get("schema")=="hadc.scoped-revision.v2":
                need(plan.get("source_scope")==self.source_scope([s for s,*_ in ops]),"REVISION_LINEAGE_INTEGRITY_FAILED")
            events=db.execute("SELECT at,step,position FROM revision_events WHERE revision=? ORDER BY rowid",(revision,)).fetchall()
            return {"revision":revision,"kind":plan["kind"],"status":status if status=="FILES_VERIFIED" else "MANUAL_HOLD",
                    "fault":fault,"checkpoint":plan["checkpoint"],"archive":plan["archive"],"parent":plan["parent"],
                    **({"source_scope":plan["source_scope"]} if plan.get("schema")=="hadc.scoped-revision.v2" else {}),
                    "files":[{"source":s,"original":image_hash(s,o),"candidate":image_hash(s,n),"status":state} for s,o,n,state,_,_ in ops],
                    "events":events,"ha_activation_verified":False,"automatic_retry":False}
