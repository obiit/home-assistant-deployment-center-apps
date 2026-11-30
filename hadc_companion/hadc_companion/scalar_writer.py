"""File revisions whose effects can be checked on numeric template sensors in Core."""
import base64
from contextlib import closing
import re
from .adapter_policy import NUMBER,scope_digest,scoped_materializer
from .broker_trust import decode,strict_json
from .file_bundle_review import canonical,exact,hash_ok
from .file_candidate_review import STR,_nodes,digest
from .isolated_broker import scope
from .scoped_file_revision import ScopedRevision,need
from .source_graph_review import discover
from .source_content_review import graph_sha256

NUMBER_TEMPLATE=re.compile(r"\{\{\s*("+NUMBER+r")\s*\}\}\Z",re.ASCII)
# Direct numeric state with an optional constant arithmetic adjustment. No template execution.
STATE_TEMPLATE=re.compile(r"\{\{\s*states\('((?:input_number|sensor)\.[a-z0-9_]{1,80})'\)\s*\|\s*float\(0\)"
                          r"(?:\s*([*+-])\s*("+NUMBER+r"))?\s*\}\}\Z",re.ASCII)
UNIQUE_ID=re.compile(r"[a-z0-9][a-z0-9_-]{0,79}\Z",re.ASCII)

def expression(raw):
    constant=NUMBER_TEMPLATE.fullmatch(raw.strip())
    if constant:return "n|"+constant[1],None
    measure=STATE_TEMPLATE.fullmatch(raw.strip())
    need(measure is not None,"SCOPE_NUMERIC_RUNTIME_REQUIRED")
    operation={None:"identity","*":"multiply","+":"add","-":"subtract"}[measure[2]]
    return "|".join(("s",measure[1],operation,measure[3] or "0")),measure[1]

def runtime_effects(files,proposal):
    operations={op["source_id_sha256"]:op for op in proposal["files"]}
    result=[]
    for source,_,adapter,old,new in files:
        need(adapter=="TEMPLATE","SCOPE_TEMPLATE_REQUIRED")
        a,b=(_nodes(data.decode("utf-8-sig")) for data in (old,new))
        for edit in operations[source]["edits"]:
            path=tuple(edit["node_path"])
            need(len(path)==4 and type(path[0]) is int and path[1]=="sensor" and type(path[2]) is int and
                 path[3]=="state","SCOPE_TEMPLATE_STATE_REQUIRED")
            uid=path[:-1]+("unique_id",)
            need(all(uid in nodes and nodes[uid].tag==STR and path in nodes and nodes[path].tag==STR for nodes in (a,b))
                 and a[uid].value==b[uid].value and UNIQUE_ID.fullmatch(a[uid].value),"SCOPE_RUNTIME_IDENTITY_UNCONFIRMED")
            values=[expression(nodes[path].value) for nodes in (a,b)]
            need(values[0][1]==values[1][1],"SCOPE_DEPENDENCY_CHANGED")
            result.append([a[uid].value,values[0][0],values[1][0]])
    result.sort()
    need(1<=len(result)<=32 and len({row[0] for row in result})==len(result),"SCOPE_RUNTIME_NOT_UNIQUE")
    return result

def operate(root,data,target,key,mount,action,call,trusted,backups,approved):
    def policy(config,proposal,target):
        bundle=scope(config,proposal,target)
        from .file_candidate_review import _read
        files=[(op["source_id_sha256"],c.binding.relative_path,c.binding.scope,
                _read(config,c.binding),c.candidate_bytes) for op,c in zip(proposal["files"],bundle.candidates,strict=True)]
        effects=runtime_effects(files,proposal)
        dependencies={v.split("|")[1] for _,v,_ in effects if v.startswith("s|")}
        return scoped_materializer(config,proposal,target,approved(),dependencies)
    def owner_id():
        ids=approved()
        need(type(ids) is list,"SCOPE_LOCAL_IDENTITIES_INVALID")
        return digest(canonical([mount,scope_digest(target,ids)]))
    owner=owner_id()
    def current():
        return trusted() and owner_id()==owner
    need(current(),"REVISION_AUTHORITY_CHANGED")
    engine=ScopedRevision(root,data,target,key,file_policy=policy)
    with closing(engine.journal.connect()) as db:
        db.execute("CREATE TABLE IF NOT EXISTS scalar_scopes(context TEXT PRIMARY KEY,owner TEXT NOT NULL)")
    def history():
        with closing(engine.journal.connect()) as db:
            return db.execute("SELECT r.id,r.post_graph FROM revisions r JOIN scalar_scopes s ON json_extract(r.plan,'$.context')=s.context "
                              "WHERE r.target=? AND s.owner=? ORDER BY r.rowid DESC LIMIT 16",(target,owner)).fetchall()
    entries=history()
    if action=="history":
        need(exact(call,()),"REVISION_ARGUMENT_INVALID")
        rows=[engine.report(entry[0]) for entry in entries]
        if rows:
            rows[0]["post_graph"]=entries[0][1]
            rows[0]["head_sources_match"]=entries[0][1]==graph_sha256(discover(root))
        return {"schema":"hadc.scalar-history.v1","target":target,"owner":owner,"revisions":rows}
    if action=="recovery-backup":
        need(exact(call,("request","parent","proposal","password")) and hash_ok(call["parent"]) and bool(entries)
             and entries[0][0]==call["parent"],"REVISION_RECOVERY_PARENT_MISMATCH")
        return engine.restore_checkpoint(call["request"],call["parent"],call["proposal"],call["password"],backups,current)
    fields={"proposal","kind","checkpoint"}
    need(action in ("plan","execute") and exact(call,fields if action=="plan" else fields|{"wire","review","consent"}),"REVISION_ARGUMENT_INVALID")
    proposal=call["proposal"];kind=call["kind"]
    with closing(engine.journal.connect()) as db:head=engine._head(db)
    need((not entries and not head and kind=="APPLY") or (entries and head and entries[0][0]==head[0]),"REVISION_FOREIGN_OR_MISSING_HEAD")
    plan,files=engine.plan(call["checkpoint"],proposal,kind)
    if head and kind=="APPLY":
        need(plan["graph"]==head[1],"SCOPE_SOURCE_DRIFT")
        with closing(engine.journal.connect()) as db:
            prior=strict_json(db.execute("SELECT plan FROM revisions WHERE id=?",(head[0],)).fetchone()[0])
        if prior["kind"]=="APPLY":
            originals={source:before for source,before,_ in plan["files"]}
            installed={source:after for source,_,after in prior["files"]}
            need(originals==installed,"SCOPE_UPDATE_SOURCE_SET_CHANGED")
    effects=runtime_effects(files,proposal)
    context=digest(canonical([owner,digest(canonical(effects))]))
    plan["context"]=context
    if action=="plan":
        return {"schema":"hadc.scalar-plan.v1","owner":owner,"effects":effects,"wire":base64.b64encode(canonical(plan)).decode("ascii")}
    wire=decode(call["wire"],16384);signed=strict_json(wire)
    need(canonical(signed)==wire and signed.get("kind")==kind and signed.get("checkpoint")==call["checkpoint"] and signed.get("context")==context,
         "REVISION_SIGNED_SCOPE_CHANGED")
    from .scoped_file_revision import REVIEW,EXECUTE,signature
    review,consent=decode(call["review"],64),decode(call["consent"],64)
    signature(engine.key,REVIEW,wire,review);signature(engine.key,EXECUTE,wire,consent)
    with closing(engine.journal.connect()) as db:db.execute("INSERT OR IGNORE INTO scalar_scopes VALUES(?,?)",(context,owner))
    return engine.execute(signed,review,consent,proposal,context=context,authorized=current)
