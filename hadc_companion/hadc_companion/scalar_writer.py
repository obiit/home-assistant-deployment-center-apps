"""Production file revisions with authenticated runtime effects and source-cohort lineage."""
import base64
from contextlib import closing
from .adapter_policy import expression,runtime_effects,effect_dependencies,scope_digest,scoped_materializer,verify_runtime_sources,source_effects
from .broker_trust import decode,strict_json
from .file_bundle_review import canonical,exact,hash_ok
from .file_candidate_review import digest
from .isolated_broker import scope,scope_path
from .scoped_file_revision import ScopedRevision,need
from .source_graph_review import discover
from .source_content_review import graph_sha256

MAX_SCOPED_REVISIONS=512
LINEAGE="scoped-v2"

def lineage_mode(db,target,requested):
    """Never migrate or reinterpret an existing ledger on the basis of a client field."""
    modes={row[0] for row in db.execute("SELECT DISTINCT json_extract(plan,'$.schema') FROM revisions WHERE target=?",(target,))}
    need(not modes or modes=={"hadc.scoped-revision.v1"} or modes=={"hadc.scoped-revision.v2"},
         "REVISION_LINEAGE_MODE_CHANGED")
    scoped=modes=={"hadc.scoped-revision.v2"} or (not modes and requested)
    need(not scoped or requested,"REVISION_LINEAGE_CLIENT_UPGRADE_REQUIRED")
    return scoped

def operate(root,data,target,key,mount,action,call,trusted,backups,approved,extended=lambda:False):
    need(type(call) is dict,"REVISION_ARGUMENT_INVALID")
    call=dict(call)
    requested="lineage" in call
    if requested:need(call.pop("lineage")==LINEAGE,"REVISION_LINEAGE_MODE_CHANGED")
    extended_initial=extended() is True
    def policy(config,proposal,target):
        bundle=scope(config,proposal,target,allow_extended=extended_initial)
        from .file_candidate_review import _read
        files=[(op["source_id_sha256"],c.binding.relative_path,c.binding.scope,
                _read(config,c.binding),c.candidate_bytes) for op,c in zip(proposal["files"],bundle.candidates,strict=True)]
        effects=runtime_effects(files,proposal)
        verify_runtime_sources(config,files,effects,expected_graph=bundle.graph_sha256)
        dependencies=effect_dependencies(effects)
        return scoped_materializer(config,proposal,target,approved(),dependencies,allow_extended=extended_initial)
    def approval_snapshot():
        ids=approved()
        need(type(ids) is list,"SCOPE_LOCAL_IDENTITIES_INVALID")
        return scope_digest(target,ids)
    approval=approval_snapshot()
    def current():
        return trusted() and approval_snapshot()==approval and (extended() is True)==extended_initial
    need(current(),"REVISION_AUTHORITY_CHANGED")
    # The same durable SQLite ledger and signing key are used in both modes.
    # Existing v1 targets keep v1 semantics. Fresh v2 clients can select v2;
    # an old client can never downgrade a v2 target, even with no local history.
    engine=ScopedRevision(root,data,target,key,file_policy=policy)
    with closing(engine.journal.connect()) as db:
        scoped=lineage_mode(db,target,requested)
        db.execute("CREATE TABLE IF NOT EXISTS scalar_scopes(context TEXT PRIMARY KEY,owner TEXT NOT NULL)")
    engine.independent_sources=scoped
    owner=digest(canonical([mount,target,digest(key),LINEAGE])) if scoped else digest(canonical([mount,approval]))
    def enrolled(rows):
        need(extended_initial or all(row[2] not in {"REST","PYSCRIPT_CANDIDATE"} and row[3] is not None and row[4] is not None for row in rows),"SCOPE_EXTENDED_ADAPTERS_NOT_ENABLED")
        ids=approved()
        need(current() and all(row[0] in ids and scope_path(row[1]) and row[2] in {"TEMPLATE","REST","PYSCRIPT_CANDIDATE"} for row in rows),
             "SCOPE_OPERATION_NOT_ENROLLED")
    def history():
        with closing(engine.journal.connect()) as db:
            need(lineage_mode(db,target,requested)==scoped,"REVISION_LINEAGE_MODE_CHANGED")
            if scoped:
                rows=db.execute("SELECT r.id,r.post_graph,s.owner FROM revisions r LEFT JOIN scalar_scopes s ON json_extract(r.plan,'$.context')=s.context "
                                "WHERE r.target=? ORDER BY r.rowid DESC LIMIT ?",(target,MAX_SCOPED_REVISIONS+1)).fetchall()
                need(len(rows)<=MAX_SCOPED_REVISIONS and all(row[2]==owner for row in rows),"REVISION_FOREIGN_OR_MISSING_HEAD")
                for revision,_,_ in rows:
                    engine.report(revision) # signature and exact stored pre/post images
                    plan=strict_json(db.execute("SELECT plan FROM revisions WHERE id=?",(revision,)).fetchone()[0])
                    effects=[]
                    for path,adapter,old,new in db.execute("SELECT path,scope,previous,desired FROM revision_files WHERE revision=?",(revision,)):
                        effects.extend(source_effects(path,adapter,old,new))
                    effects.sort(key=lambda row:row[0])
                    need(len({row[0] for row in effects})==len(effects) and
                         plan["context"]==digest(canonical([owner,plan["source_scope"],digest(canonical(effects))])),
                         "REVISION_SIGNED_SCOPE_CHANGED")
                return [(row[0],row[1]) for row in rows]
            return db.execute("SELECT r.id,r.post_graph FROM revisions r JOIN scalar_scopes s ON json_extract(r.plan,'$.context')=s.context "
                              "WHERE r.target=? AND s.owner=? ORDER BY r.rowid DESC LIMIT 16",(target,owner)).fetchall()
    entries=history()
    if action=="history":
        need(exact(call,()),"REVISION_ARGUMENT_INVALID")
        rows=[engine.report(entry[0]) for entry in entries]
        if scoped:
            # A bounded, complete, newest-first projection. Desktop compares it
            # to every signed local revision, not just the latest global head.
            rows=[{k:row[k] for k in ("revision","status","source_scope")} for row in rows]
        if rows:
            rows[0]["post_graph"]=entries[0][1]
            rows[0]["head_sources_match"]=entries[0][1]==graph_sha256(discover(root))
        need(current(),"REVISION_AUTHORITY_CHANGED")
        return {"schema":"hadc.scalar-history.v2" if scoped else "hadc.scalar-history.v1","target":target,"owner":owner,"revisions":rows}
    if scoped:need(len(entries)<MAX_SCOPED_REVISIONS,"REVISION_LINEAGE_LIMIT")
    if action=="recovery-backup":
        need(exact(call,("request","parent","proposal","password")) and hash_ok(call["parent"]) and bool(entries)
             and (any(row[0]==call["parent"] for row in entries) if scoped else entries[0][0]==call["parent"]),"REVISION_RECOVERY_PARENT_MISMATCH")
        graph,rows,_=engine.restore_sources(call["parent"],call["proposal"])
        enrolled(rows)
        verify_runtime_sources(root,rows,runtime_effects(rows,call["proposal"]),expected_graph=graph)
        return engine.restore_checkpoint(call["request"],call["parent"],call["proposal"],call["password"],backups,current)
    fields={"proposal","kind","checkpoint"}
    need(action in ("plan","execute") and exact(call,fields if action=="plan" else fields|{"wire","review","consent"}),"REVISION_ARGUMENT_INVALID")
    proposal=call["proposal"];kind=call["kind"]
    if any(op.get('operation')=='CREATE_TEMPLATE_FILE' for op in proposal.get('files',[])):
        need(scoped and extended_initial,'CREATE_REQUIRES_SCOPED_EXTENDED_ADAPTER')
    with closing(engine.journal.connect()) as db:head=engine._head(db)
    need((not entries and not head and kind=="APPLY") or (entries and head and entries[0][0]==head[0]),"REVISION_FOREIGN_OR_MISSING_HEAD")
    plan,files=engine.plan(call["checkpoint"],proposal,kind)
    enrolled(files)
    if head and kind=="APPLY" and not scoped:
        need(plan["graph"]==head[1],"SCOPE_SOURCE_DRIFT")
        with closing(engine.journal.connect()) as db:
            prior=strict_json(db.execute("SELECT plan FROM revisions WHERE id=?",(head[0],)).fetchone()[0])
        if prior["kind"]=="APPLY":
            originals={source:before for source,before,_ in plan["files"]}
            installed={source:after for source,_,after in prior["files"]}
            need(originals==installed,"SCOPE_UPDATE_SOURCE_SET_CHANGED")
    effects=runtime_effects(files,proposal)
    need(scoped or not any(row[0].startswith("rest:") and "absent" in row[1:3] for row in effects),
         "CREATE_REQUIRES_SCOPED_EXTENDED_ADAPTER")
    verify_runtime_sources(root,files,effects,expected_graph=plan["graph"])
    context=digest(canonical([owner,plan["source_scope"],digest(canonical(effects))] if scoped else [owner,digest(canonical(effects))]))
    plan["context"]=context
    if action=="plan":
        return {"schema":"hadc.scalar-plan.v2" if scoped else "hadc.scalar-plan.v1","owner":owner,"effects":effects,"wire":base64.b64encode(canonical(plan)).decode("ascii")}
    wire=decode(call["wire"],16384);signed=strict_json(wire)
    need(canonical(signed)==wire and signed.get("kind")==kind and signed.get("checkpoint")==call["checkpoint"] and signed.get("context")==context,
         "REVISION_SIGNED_SCOPE_CHANGED")
    from .scoped_file_revision import REVIEW,EXECUTE,signature
    review,consent=decode(call["review"],64),decode(call["consent"],64)
    signature(engine.key,REVIEW,wire,review);signature(engine.key,EXECUTE,wire,consent)
    with closing(engine.journal.connect()) as db:
        need(lineage_mode(db,target,requested)==scoped,"REVISION_LINEAGE_MODE_CHANGED")
        db.execute("INSERT OR IGNORE INTO scalar_scopes VALUES(?,?)",(context,owner))
        need(db.execute("SELECT owner FROM scalar_scopes WHERE context=?",(context,)).fetchone()==(owner,),"REVISION_FOREIGN_OR_MISSING_HEAD")
    return engine.execute(signed,review,consent,proposal,context=context,authorized=current)
