"""File admission for scoped, declarative revisions. The web service can only review.
Policy is local input; package fields cannot declare their own write scope."""
from __future__ import annotations

import re
import ast
from pathlib import PurePosixPath
import os
import yaml
from yaml.nodes import MappingNode,ScalarNode,SequenceNode

from .file_bundle_review import canonical, hash_ok, prepare, require
from .file_candidate_review import STR, _nodes, _shape, _read, digest, CREATE_TEMPLATE_PATH
from .source_content_review import graph_sha256,sensitive
from .source_graph_review import discover,components,DIR_FLAGS,read_file,ScopeError

NUMBER = r"-?(?:0|[1-9][0-9]{0,5})(?:\.[0-9]{1,6})?"
ENTITY = r"(?:sensor|binary_sensor|input_number|input_boolean)\.[a-z0-9_]{1,80}"
# This grammar has no function supplied by the package, attribute lookup, network or filesystem.
VALUE = re.compile(r"\{\{\s*(?:" + NUMBER + r"|states\('(" + ENTITY +
                   r")'\)\s*\|\s*float\(0\)(?:\s*[+*-]\s*" + NUMBER + r")?)\s*\}\}\Z", re.ASCII)


NUMBER_TEMPLATE=re.compile(r"\{\{\s*("+NUMBER+r")\s*\}\}\Z",re.ASCII)
STATE_TEMPLATE=re.compile(r"\{\{\s*states\('((?:input_number|sensor)\.[a-z0-9_]{1,80})'\)\s*\|\s*float\(0\)"
                          r"(?:\s*([*+-])\s*("+NUMBER+r"))?\s*\}\}\Z",re.ASCII)
# Explicit text-state grammar for existing non-numeric template sensors.
# No arbitrary Jinja, calls, attributes, control flow, escaping or filters.
TEXT_PART=r"[A-Za-zÅÄÖåäö0-9_:/%. +,-]{1,120}"
TEXT_INPUT=r"(?:sensor|binary_sensor|input_text|input_boolean|input_number)\.[a-z0-9_]{1,80}"
TEXT_LITERAL=re.compile(r"\{\{\s*'("+TEXT_PART+r")'\s*\}\}\Z")
TEXT_STATE=re.compile(r"\{\{\s*(?:'("+TEXT_PART+r")'\s*~\s*)?states\('("+TEXT_INPUT+r")'\)(?:\s*~\s*'("+TEXT_PART+r")')?\s*\}\}\Z")

UNIQUE_ID=re.compile(r"[a-z0-9][a-z0-9_-]{0,79}\Z",re.ASCII)
# Only runtime-observable fields of an existing modern template sensor. These
# are deliberately not a generic allowlist for arbitrary YAML integrations.
ATTRIBUTES=frozenset(("icon","unit_of_measurement","device_class","state_class"))
ATTRIBUTE_TEXT=re.compile(r"[A-Za-z0-9_:/%. -]{1,64}\Z",re.ASCII)

def expression(raw, allow_text=False):
    constant=NUMBER_TEMPLATE.fullmatch(raw.strip())
    if constant:return "n|"+constant[1],None
    if allow_text:
        text=TEXT_LITERAL.fullmatch(raw.strip())
        if text:
            value=text[1]
            require(value.strip()==value and not sensitive(value) and any(c.isalpha() for c in value) and
                    value.lower() not in {"unknown","unavailable","none","null","true","false"},"SCOPE_TEXT_RUNTIME_REQUIRED")
            return "t|"+value,None
        copy=TEXT_STATE.fullmatch(raw.strip())
        if copy:
            prefix,dep,suffix=copy[1] or "",copy[2],copy[3] or ""
            require(not sensitive(prefix) and not sensitive(suffix),"SCOPE_TEXT_RUNTIME_REQUIRED")
            return "|".join(("u",dep,prefix,suffix)),dep
    measure=STATE_TEMPLATE.fullmatch(raw.strip())
    require(measure is not None,"SCOPE_NUMERIC_RUNTIME_REQUIRED")
    operation={None:"identity","*":"multiply","+":"add","-":"subtract"}[measure[2]]
    return "|".join(("s",measure[1],operation,measure[3] or "0")),measure[1]

def sensor_path(path):
    return len(path)==3 and type(path[0]) is int and path[1]=="sensor" and type(path[2]) is int

def _state_effect(a,b,path,adapter="TEMPLATE",fields=None):
    require(all(not any((path[0],key) in nodes for key in ("trigger","triggers","action","actions","condition","conditions")) for nodes in (a,b)),
            "SCOPE_TRIGGERED_TEMPLATE_UNQUALIFIED")
    uid=path+("unique_id",); state=path+(("state" if adapter=="TEMPLATE" else "value_template"),)
    require(all(uid in nodes and nodes[uid].tag==STR for nodes in (a,b))
            and a[uid].value==b[uid].value and UNIQUE_ID.fullmatch(a[uid].value),"SCOPE_RUNTIME_IDENTITY_UNCONFIRMED")
    identity=a[uid].value if adapter=="TEMPLATE" else "rest:"+a[uid].value
    # For REST attribute-only revisions the remote payload is not known to
    # HADC. The expression must be untouched; verify availability and the
    # exact changed attributes, not a fictional expected REST payload.
    if adapter=="REST" and fields and "value_template" not in fields:
        require((state not in a and state not in b) or (state in a and state in b and
                a[state].tag==STR and b[state].tag==STR and a[state].value==b[state].value),"SCOPE_EDIT_UNQUALIFIED")
        return [identity,"available","available"]
    require(all(state in nodes and nodes[state].tag==STR for nodes in (a,b)),"SCOPE_RUNTIME_IDENTITY_UNCONFIRMED")
    values=[expression(nodes[state].value,allow_text=adapter=="TEMPLATE") for nodes in (a,b)]
    is_text=[value[0].startswith(("t|","u|")) for value in values]
    require(is_text[0]==is_text[1],"SCOPE_RUNTIME_VALUE_TYPE_CHANGED")
    if is_text[0]:
        require(all(not any(path+(field,) in nodes for field in ("device_class","state_class","unit_of_measurement"))
                    for nodes in (a,b)),"SCOPE_TEXT_SENSOR_METADATA_UNQUALIFIED")
    require(values[0][1]==values[1][1],"SCOPE_DEPENDENCY_CHANGED")
    return [identity,values[0][0],values[1][0]]

def _attribute(nodes,path,key):
    n=nodes.get(path+(key,))
    if n is None:return None
    require(n.tag==STR and ATTRIBUTE_TEXT.fullmatch(n.value) is not None,"SCOPE_RUNTIME_ATTRIBUTE_UNQUALIFIED")
    if key=="icon":require(re.fullmatch(r"mdi:[a-z0-9-]{1,60}",n.value) is not None,"SCOPE_RUNTIME_ATTRIBUTE_UNQUALIFIED")
    return n.value

def yaml_node_effects(old,new,adapter):
    """Qualify the complete semantic diff, including subtree edits.

    Node paths and hashes were verified by the existing materializer. Here we
    independently prove that every changed leaf has an observable runtime
    contract, and forbid any identity, trigger, service or dependency change.
    Symmetric for selective restoration from the journaled before-image.
    """
    from yaml.nodes import MappingNode
    require(adapter in {"TEMPLATE","REST"},"SCOPE_EXECUTABLE_OR_ADAPTER_UNQUALIFIED")
    state_key="state" if adapter=="TEMPLATE" else "value_template"
    a,b=(_nodes(data.decode("utf-8-sig")) for data in (old,new))
    changes={}
    for path in set(a)|set(b):
        x,y=a.get(path),b.get(path)
        if x is not None and y is not None and _shape(x)==_shape(y):continue
        if isinstance(x,MappingNode) and isinstance(y,MappingNode):
            keys1={k.value for k,_ in x.value};keys2={k.value for k,_ in y.value}
            # Ignore semantic-free key order, but additions/removals only in
            # an existing sensor definition and only for qualified attributes.
            if keys1==keys2:continue
            require(sensor_path(path) and keys1.symmetric_difference(keys2)<=ATTRIBUTES,"SCOPE_EDIT_UNQUALIFIED")
            continue
        require(sensor_path(path[:-1]) and path[-1] in (ATTRIBUTES|{state_key}) and
                (path[-1]!=state_key or (x is not None and y is not None)),"SCOPE_EDIT_UNQUALIFIED")
        changes.setdefault(path[:-1],set()).add(path[-1])
    require(1<=len(changes)<=32,"SCOPE_RUNTIME_NOT_UNIQUE")
    result=[]
    for path,fields in changes.items():
        row=_state_effect(a,b,path,adapter,fields)
        attributes=sorted(fields & ATTRIBUTES)
        if attributes:
            row += [{key:_attribute(nodes,path,key) for key in attributes} for nodes in (a,b)]
        result.append(row)
    result.sort(key=lambda row:row[0])
    require(len({row[0] for row in result})==len(result),"SCOPE_RUNTIME_NOT_UNIQUE")
    return result

def template_node_effects(old,new):
    return yaml_node_effects(old,new,"TEMPLATE")


PYSCRIPT_FILE=re.compile(r"pyscript/([a-z][a-z0-9_]{0,47})\.py\Z",re.ASCII)
PYSCRIPT_TEXT=re.compile(r"[A-Za-z0-9_:/%. +,-]{1,120}\Z",re.ASCII)


def _pyscript_expr(node,text):
    # No execution or Python import. Parse the actual source and translate
    # only a tiny, declarative, runtime-observable expression grammar.
    raw=ast.get_source_segment(text,node) or ""
    if re.fullmatch(NUMBER,raw,re.ASCII):
        require(isinstance(node,(ast.Constant,ast.UnaryOp)),"SCOPE_EDIT_UNQUALIFIED")
        return "n|"+raw,None
    if isinstance(node,ast.Constant) and type(node.value) is str:
        require(PYSCRIPT_TEXT.fullmatch(node.value) and node.value.strip()==node.value and
                node.value not in {"unknown","unavailable"},"SCOPE_EDIT_UNQUALIFIED")
        return "t|"+node.value,None
    operand="0"; operation="identity"
    if isinstance(node,ast.BinOp):
        operation={ast.Add:"add",ast.Sub:"subtract",ast.Mult:"multiply"}.get(type(node.op))
        operand=ast.get_source_segment(text,node.right) or ""
        require(operation and re.fullmatch(NUMBER,operand,re.ASCII),"SCOPE_EDIT_UNQUALIFIED")
        node=node.left
    require(isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=="float" and
            len(node.args)==1 and not node.keywords,"SCOPE_EDIT_UNQUALIFIED")
    read=node.args[0]
    require(isinstance(read,ast.Call) and isinstance(read.func,ast.Attribute) and read.func.attr=="get" and
            isinstance(read.func.value,ast.Name) and read.func.value.id=="state" and len(read.args)==1 and
            not read.keywords and isinstance(read.args[0],ast.Constant) and type(read.args[0].value) is str and
            re.fullmatch(r"(?:input_number|sensor)\.[a-z0-9_]{1,80}",read.args[0].value,re.ASCII),"SCOPE_EDIT_UNQUALIFIED")
    dep=read.args[0].value
    return "|".join(("s",dep,operation,operand)),dep


def _pyscript_contract(path,raw):
    module=PYSCRIPT_FILE.fullmatch(path)
    require(module is not None,"SCOPE_EXECUTABLE_OR_ADAPTER_UNQUALIFIED")
    try:
        text=raw.decode("utf-8-sig"); tree=ast.parse(text)
    except (UnicodeError,SyntaxError,ValueError,RecursionError):
        require(False,"SCOPE_EDIT_UNQUALIFIED")
    require(1<=len(tree.body)<=32,"SCOPE_EDIT_UNQUALIFIED")
    outputs={}
    reserved={"state","float","time_trigger","state_trigger","task","log","service","event","pyscript","range","int","str","bool"}
    def local_name(name):
        return re.fullmatch(r"[a-z][a-z0-9_]{0,47}",name,re.ASCII) and name not in reserved
    def publish(statements, *, locals_allowed=False):
        require(1<=len(statements)<=32,"SCOPE_EDIT_UNQUALIFIED")
        emitted=[]; bindings={}; used=set()
        for stmt in statements:
            # Single-assignment locals, with the same expression grammar used
            # by direct state.set. Never execute arbitrary Python, resolve a
            # global name, or permit aliases to callable objects.
            if locals_allowed and isinstance(stmt,ast.Assign):
                require(len(stmt.targets)==1 and isinstance(stmt.targets[0],ast.Name) and
                        local_name(stmt.targets[0].id) and stmt.targets[0].id not in bindings and
                        stmt.targets[0].id not in function_names and stmt.type_comment is None,
                        "SCOPE_EDIT_UNQUALIFIED")
                bindings[stmt.targets[0].id]=_pyscript_expr(stmt.value,text)
                continue
            require(isinstance(stmt,ast.Expr) and isinstance(stmt.value,ast.Call),"SCOPE_EDIT_UNQUALIFIED")
            call=stmt.value
            require(isinstance(call.func,ast.Attribute) and call.func.attr=="set" and
                    isinstance(call.func.value,ast.Name) and call.func.value.id=="state" and
                    len(call.args)==2 and not call.keywords and isinstance(call.args[0],ast.Constant) and
                    type(call.args[0].value) is str,"SCOPE_EDIT_UNQUALIFIED")
            entity=call.args[0].value
            require(re.fullmatch(r"pyscript\.[a-z][a-z0-9_]{0,79}",entity,re.ASCII) and
                    (entity=="pyscript."+module[1] or entity.startswith("pyscript."+module[1]+"_")) and
                    entity not in outputs and len(outputs)<32,"SCOPE_EDIT_UNQUALIFIED")
            value=call.args[1]
            if locals_allowed and isinstance(value,ast.Name):
                require(value.id in bindings,"SCOPE_EDIT_UNQUALIFIED")
                used.add(value.id)
                outputs[entity]=bindings[value.id]
            else:
                outputs[entity]=_pyscript_expr(value,text)
            emitted.append(entity)
        require(emitted and used==set(bindings),"SCOPE_EDIT_UNQUALIFIED")
        return tuple(emitted)
    # Existing top-level publications retain their original contract.
    if all(isinstance(stmt,ast.Expr) for stmt in tree.body):
        publish(tree.body)
        return module[1],outputs,("top-level",)
    # Every independent publisher must have a startup witness. No mixed
    # top-level execution, global assignments, imports or service registration.
    require(1<=len(tree.body)<=8 and all(isinstance(fn,ast.FunctionDef) for fn in tree.body),"SCOPE_EDIT_UNQUALIFIED")
    function_names={fn.name for fn in tree.body}
    require(len(function_names)==len(tree.body) and all(re.fullmatch(r"[a-z][a-z0-9_]{0,47}",n,re.ASCII) and n not in {"state","float","time_trigger","state_trigger"} for n in function_names),"SCOPE_EDIT_UNQUALIFIED")
    contracts=[]
    for fn in tree.body:
        args=fn.args
        require(not (args.posonlyargs or args.args or args.kwonlyargs or args.vararg or args.kwarg or
                     args.defaults or args.kw_defaults or fn.returns or fn.type_comment or getattr(fn,"type_params",[])),
                "SCOPE_EDIT_UNQUALIFIED")
        require(1<=len(fn.decorator_list)<=2,"SCOPE_EDIT_UNQUALIFIED")
        decorators={}
        for dec in fn.decorator_list:
            require(isinstance(dec,ast.Call) and isinstance(dec.func,ast.Name) and
                    dec.func.id in {"time_trigger","state_trigger"} and dec.func.id not in decorators and
                    not dec.keywords and 1<=len(dec.args)<=32 and
                    all(isinstance(arg,ast.Constant) and type(arg.value) is str for arg in dec.args),"SCOPE_EDIT_UNQUALIFIED")
            decorators[dec.func.id]=tuple(arg.value for arg in dec.args)
        require(decorators.get("time_trigger")==("startup",),"SCOPE_PYSCRIPT_STARTUP_REQUIRED")
        emitted=publish(fn.body,locals_allowed=True)
        deps={outputs[entity][1] for entity in emitted if outputs[entity][1] is not None}
        if "state_trigger" in decorators:
            watched=decorators["state_trigger"]
            require(len(watched)==len(set(watched)) and set(watched)==deps,"SCOPE_PYSCRIPT_TRIGGER_UNQUALIFIED")
        # Preserve entry point, decorator order, trigger identities and
        # disjoint outputs per function across both APPLY and RESTORE.
        contracts.append(("triggered",fn.name,tuple(decorators.items()),emitted))
    return module[1],outputs,tuple(contracts)


def pyscript_outputs(path,raw):
    module,outputs,_=_pyscript_contract(path,raw)
    return module,outputs


def pyscript_effects(path,old,new):
    module,a,old_contract=_pyscript_contract(path,old)
    _,b,new_contract=_pyscript_contract(path,new)
    require(old_contract==new_contract,"SCOPE_EDIT_UNQUALIFIED")
    require(a.keys()==b.keys() and a!=b and all(a[k][1]==b[k][1] for k in a),"SCOPE_EDIT_UNQUALIFIED")
    return [["pyscript:"+module+":"+entity,a[entity][0],b[entity][0]] for entity in sorted(a)]


def create_template_effects(data):
    """New modern state-based sensor(s), no executable or trigger subtree."""
    nodes=_nodes(data.decode('utf-8-sig'))
    root=nodes[()]
    require(isinstance(root,SequenceNode) and len(root.value)==1 and
            isinstance(nodes.get((0,'sensor')),SequenceNode) and
            1<=len(nodes[(0,'sensor')].value)<=8 and isinstance(nodes[(0,)],MappingNode) and
            {k.value for k,_ in nodes[(0,)].value}=={'sensor'},'SCOPE_CREATE_TEMPLATE_UNQUALIFIED')
    result=[]
    for i,definition in enumerate(nodes[(0,'sensor')].value):
        path=(0,'sensor',i)
        require(isinstance(definition,MappingNode) and {k.value for k,_ in definition.value}=={'name','unique_id','state'} and
                all(isinstance(nodes[path+(k,)],ScalarNode) and nodes[path+(k,)].tag==STR for k in ('name','unique_id','state')),
                'SCOPE_CREATE_TEMPLATE_UNQUALIFIED')
        name,uid,state=(nodes[path+(k,)].value for k in ('name','unique_id','state'))
        require(1<=len(name)<=100 and name.strip()==name and re.fullmatch(r'[A-Za-zÅÄÖåäö0-9 _.-]+',name) and
                UNIQUE_ID.fullmatch(uid) and not sensitive(name) and not sensitive(uid),'SCOPE_CREATE_TEMPLATE_UNQUALIFIED')
        value,_=expression(state,allow_text=True)
        result.append([uid,'absent',value])
    require(len({row[0] for row in result})==len(result),'SCOPE_RUNTIME_NOT_UNIQUE')
    return sorted(result,key=lambda row:row[0])


def source_effects(path,adapter,old,new):
    if old is None or new is None:
        require(adapter=='TEMPLATE' and CREATE_TEMPLATE_PATH.fullmatch(path) and (old is None)!=(new is None),
                'SCOPE_CREATE_TEMPLATE_UNQUALIFIED')
        effects=create_template_effects(new if old is None else old)
        return effects if old is None else [[uid,after,before] for uid,before,after in effects]
    return pyscript_effects(path,old,new) if adapter=="PYSCRIPT_CANDIDATE" else yaml_node_effects(old,new,adapter)


def runtime_effects(files,proposal):
    operations={op["source_id_sha256"]:op for op in proposal["files"]}
    result=[]
    for source,path,adapter,old,new in files:
        op=operations[source]
        if old is None or new is None:
            require(op['operation']=='CREATE_TEMPLATE_FILE','SCOPE_CREATE_TEMPLATE_UNQUALIFIED')
            result.extend(source_effects(path,adapter,old,new));continue
        if adapter=="PYSCRIPT_CANDIDATE":
            require(op["operation"]=="REPLACE_PYSCRIPT","SCOPE_EXECUTABLE_OR_ADAPTER_UNQUALIFIED")
            result.extend(pyscript_effects(path,old,new));continue
        require(adapter in {"TEMPLATE","REST"},"SCOPE_TEMPLATE_REQUIRED")
        if op["operation"]=="REPLACE_YAML_NODES":
            result.extend(yaml_node_effects(old,new,adapter));continue
        require(op["operation"]=="EDIT_TEMPLATE_SCALARS","SCOPE_EXECUTABLE_OR_ADAPTER_UNQUALIFIED")
        a,b=(_nodes(data.decode("utf-8-sig")) for data in (old,new))
        for edit in op["edits"]:
            path=tuple(edit["node_path"])
            require(sensor_path(path[:-1]) and path[-1]==("state" if adapter=="TEMPLATE" else "value_template"),"SCOPE_TEMPLATE_STATE_REQUIRED")
            result.append(_state_effect(a,b,path[:-1],adapter,{path[-1]}))
    result.sort(key=lambda row:row[0])
    require(1<=len(result)<=32 and len({row[0] for row in result})==len(result),"SCOPE_RUNTIME_NOT_UNIQUE")
    return result

def verify_runtime_sources(root, files, effects):
    """Reject duplicate affected unique IDs across observed template sources.

    This is additional source evidence, not proof of HA registry identity.
    The Desktop independently checks the actual entity and its runtime effect.
    """
    graph=discover(root)
    wanted={r[0] for r in effects}
    counts=dict.fromkeys(wanted,0)
    selected={row[1] for row in files if row[3] is not None}
    absent={row[0] for row in effects if row[1]=='absent'}
    pyscript_wanted={r[0].split(":",2)[2]:r[0] for r in effects if r[0].startswith("pyscript:")}
    require(len(pyscript_wanted)==sum(r[0].startswith("pyscript:") for r in effects),"SCOPE_RUNTIME_NOT_UNIQUE")
    rest_wanted=any(k.startswith("rest:") for k in wanted)
    template_wanted=any(":" not in k for k in wanted)
    observed=set()
    fd=os.open(root,DIR_FLAGS)
    try:
        for entry in graph["files"]:
            scopes=set(entry["scopes"])
            path=entry["path"]
            if "PYSCRIPT_CANDIDATE" in scopes and pyscript_wanted:
                raw=read_file(fd,path)
                if path in selected:
                    module,outputs=pyscript_outputs(path,raw)
                    observed.add(path)
                    for entity in outputs:
                        identity="pyscript:"+module+":"+entity
                        require(identity in wanted,"SCOPE_RUNTIME_IDENTITY_UNCONFIRMED")
                        counts[identity]+=1
                else:
                    # Reject any explicit cross-file reference to a selected
                    # output (including reads). This is conservative, not a
                    # sandbox or proof against dynamically computed names.
                    text=raw.decode("utf-8-sig")
                    require(not any(entity in text for entity in pyscript_wanted),"SCOPE_RUNTIME_IDENTITY_UNCONFIRMED")
                continue
            # For CREATE also check the root/template and package sources,
            # not only included template files. Reject ambiguous graphs.
            relevant=(template_wanted and "TEMPLATE" in scopes) or (rest_wanted and bool(scopes & {"REST","SENSOR","ROOT"})) or (bool(absent) and bool(scopes & {'ROOT','PACKAGES'}))
            if not relevant:continue
            raw=read_file(fd,path)
            if path in selected:observed.add(path)
            for key,node in _nodes(raw.decode("utf-8-sig")).items():
                if not key or key[-1]!="unique_id" or node.tag!=STR:continue
                if ("TEMPLATE" in scopes or node.value in absent) and node.value in wanted:counts[node.value]+=1
                if (scopes & {"REST","SENSOR"} or "ROOT" in scopes and key[0] in {"rest","sensor"}) and "rest:"+node.value in wanted:counts["rest:"+node.value]+=1
        require(selected==observed and all(v==(0 if key in absent else 1) for key,v in counts.items()),"SCOPE_RUNTIME_IDENTITY_UNCONFIRMED")
        require(discover(root)==graph,"SCOPE_GRAPH_CHANGED")
    finally:os.close(fd)

def effect_dependencies(effects):
    return {value.split("|")[1] for row in effects for value in row[1:3] if value.startswith(("s|","u|"))}

def scope_digest(target, identities):
    require(hash_ok(target) and 1 <= len(identities) <= 8 and all(hash_ok(v) for v in identities)
            and len(set(identities))==len(identities), "SCOPE_LOCAL_IDENTITIES_INVALID")
    return digest(canonical({"target":target,"sources":sorted(identities),"policy":"template-scalar.v1"}))

def direct_template_owner(root,graph,path,adapter="TEMPLATE"):
    """Prove the selected template file is a direct top-level include or an
    existing list member of the direct top-level merge-list. No inferred
    nested ownership, root edits or directory creation. HA still validates
    the configuration and the independently observed runtime identity.
    """
    fd=os.open(root,DIR_FLAGS)
    try:
        raw=read_file(fd,"configuration.yaml")
        doc=yaml.compose(raw.decode("utf-8-sig"),Loader=yaml.SafeLoader)
        require(isinstance(doc,MappingNode),"SCOPE_INCLUDE_OWNER_UNPROVEN")
        entries=[v for k,v in doc.value if isinstance(k,ScalarNode) and k.value==adapter.lower()]
        require(len(entries)==1 and isinstance(entries[0],ScalarNode),"SCOPE_INCLUDE_OWNER_UNPROVEN")
        node=entries[0]
        edges=[e for e in graph["includes"] if e["to"]==path]
        require(len(edges)==1 and edges[0]["from"]=="configuration.yaml" and edges[0]["scope_candidate"]==adapter and
                edges[0]["tag"]==node.tag and edges[0]["line"]==node.start_mark.line+1,"SCOPE_INCLUDE_OWNER_UNPROVEN")
        value=node.value if node.tag=="!include" else node.value.removesuffix("/")
        components(value)
        if node.tag=="!include":
            require(path==value,"SCOPE_INCLUDE_OWNER_UNPROVEN")
        else:
            require(node.tag=="!include_dir_merge_list" and path.startswith(value+"/") and path.endswith(".yaml"),"SCOPE_INCLUDE_OWNER_UNPROVEN")
            members=[e["to"] for e in graph["includes"] if e["from"]=="configuration.yaml" and e["line"]==node.start_mark.line+1]
            require(len(members)==len(set(members)) and path in members and all(m.startswith(value+"/") and m.endswith(".yaml") for m in members),"SCOPE_INCLUDE_OWNER_UNPROVEN")
            for member in members:
                loaded=yaml.compose(read_file(fd,member).decode("utf-8-sig"),Loader=yaml.SafeLoader)
                require(isinstance(loaded,SequenceNode),"SCOPE_INCLUDE_LIST_REQUIRED")
    except (OSError,ValueError,UnicodeError,yaml.YAMLError,ScopeError):
        from .file_candidate_review import CandidateError
        raise CandidateError("SCOPE_INCLUDE_OWNER_UNPROVEN") from None
    finally:os.close(fd)

def create_template_owner(root,graph,path):
    # Restrict the new filename to the already confined directory. Require an
    # existing, unambiguous direct merge-list owner and at least one sibling
    # as a positive witness that this directory belongs to active YAML scope.
    require(CREATE_TEMPLATE_PATH.fullmatch(path),'CREATE_SOURCE_BINDING_INVALID')
    siblings=[row['path'] for row in graph['files'] if row['path'].startswith('hadc-managed/') and row['scopes']==['TEMPLATE']]
    require(siblings and path not in siblings and not any(row['path']==path for row in graph['files']),
            'SCOPE_INCLUDE_OWNER_UNPROVEN')
    fd=os.open(root,DIR_FLAGS)
    try:
        nodes=_nodes(read_file(fd,'configuration.yaml').decode('utf-8-sig'))
        node=nodes.get(('template',))
        require(isinstance(node,ScalarNode) and node.tag=='!include_dir_merge_list' and
                node.value.removesuffix('/')=='hadc-managed','SCOPE_INCLUDE_OWNER_UNPROVEN')
        # No other include of this directory or descendant from any scope.
        expected=[e for e in graph['includes'] if e['to'].startswith('hadc-managed/')]
        require(len(expected)==len(siblings) and {e['to'] for e in expected}==set(siblings) and
                all(e['from']=='configuration.yaml' and e['line']==node.start_mark.line+1 and
                    e['tag']==node.tag and e['scope_candidate']=='TEMPLATE' for e in expected),
                'SCOPE_INCLUDE_OWNER_UNPROVEN')
        for sibling in siblings:direct_template_owner(root,graph,sibling)
    finally:os.close(fd)
    return sorted(siblings)


def assess(root, proposal, target, approved_ids=(), observed_entities=(), allow_extended=False):
    bundle=prepare(root,proposal,target)
    require(all(op["operation"] in {"EDIT_TEMPLATE_SCALARS","REPLACE_YAML_NODES","REPLACE_PYSCRIPT","CREATE_TEMPLATE_FILE"} for op in proposal["files"]),
            "SCOPE_EXECUTABLE_OR_ADAPTER_UNQUALIFIED")
    graph=discover(root)
    # An absent optional executable source directory cannot own an included YAML sensor.
    blocking = [row for row in graph["issues"] if not (
        row.get("code") == "PYSCRIPT_DIRECTORY_NOT_OBSERVED" and row.get("source") == "pyscript")]
    require(graph_sha256(graph)==bundle.graph_sha256 and not blocking, "SCOPE_GRAPH_INCOMPLETE")
    items=[]
    for op,candidate in zip(proposal["files"],bundle.candidates,strict=True):
        binding=candidate.binding
        if op['operation']=='CREATE_TEMPLATE_FILE':
            require(allow_extended is True,'SCOPE_EXTENDED_ADAPTERS_NOT_ENABLED')
            effects=create_template_effects(candidate.candidate_bytes)
            create_template_owner(root,graph,binding.relative_path)
            verify_runtime_sources(root,[(op['source_id_sha256'],binding.relative_path,binding.scope,None,candidate.candidate_bytes)],effects)
            dependencies=effect_dependencies(effects)
            require(observed_entities is None or dependencies<=set(observed_entities),'SCOPE_DEPENDENCY_UNVERIFIED')
            items.append({'source':op['source_id_sha256'],'adapter':'template','original':binding.original_sha256,
                          'candidate':digest(candidate.candidate_bytes),'dependencies':sorted(dependencies)})
            continue
        require(binding.scope not in {"REST","PYSCRIPT_CANDIDATE"} or allow_extended is True,"SCOPE_EXTENDED_ADAPTERS_NOT_ENABLED")
        require((op["operation"]=="EDIT_TEMPLATE_SCALARS" and binding.scope in {"TEMPLATE","REST"}) or
                (op["operation"]=="REPLACE_YAML_NODES" and binding.scope in {"TEMPLATE","REST"}) or
                (op["operation"]=="REPLACE_PYSCRIPT" and binding.scope=="PYSCRIPT_CANDIDATE"),
                "SCOPE_EXECUTABLE_OR_ADAPTER_UNQUALIFIED")
        path=PurePosixPath(binding.relative_path)
        if binding.scope!="PYSCRIPT_CANDIDATE":direct_template_owner(root,graph,str(path),binding.scope)
        dependencies=set()
        if op["operation"] in {"REPLACE_YAML_NODES","REPLACE_PYSCRIPT"}:
            try:
                dependencies=effect_dependencies(source_effects(str(path),binding.scope,_read(root,binding),candidate.candidate_bytes))
            except Exception as error:
                from .file_candidate_review import CandidateError
                if not isinstance(error,CandidateError):raise
                # The review still returns the exact candidate as read-only.
                raise CandidateError("SCOPE_EDIT_UNQUALIFIED") from None
        else:
            for edit in op["edits"]:
                require(edit["operation"]=="REPLACE_SCALAR","SCOPE_EDIT_UNQUALIFIED")
                # Preserve the read-only review outcome for unqualified
                # scalar expressions; do not turn it into write authority.
                from .file_candidate_review import CandidateError
                try:
                    _,dep=expression(edit["new_template"],allow_text=binding.scope=="TEMPLATE")
                except CandidateError:
                    raise CandidateError("SCOPE_TEMPLATE_EXPRESSION_UNQUALIFIED") from None
                if dep:dependencies.add(dep)
        if observed_entities is not None:
            require(dependencies<=set(observed_entities),"SCOPE_DEPENDENCY_UNVERIFIED")
        items.append({"source":op["source_id_sha256"],"adapter":binding.scope.lower(),
                      "original":binding.original_sha256,"candidate":digest(candidate.candidate_bytes),
                      "dependencies":sorted(dependencies)})
    require(discover(root)==graph,"SCOPE_GRAPH_CHANGED")
    return {"schema":"hadc.scoped-file-assessment.v1","target":target,"graph":bundle.graph_sha256,
            "proposal":bundle.proposal_sha256,"files":items,"write_authorized":False,
            "in_local_scope":all(x["source"] in approved_ids for x in items)}

def scoped_materializer(root, proposal, target, approved_ids, observed_entities, allow_extended=False):
    require(observed_entities is not None, "SCOPE_DEPENDENCY_UNVERIFIED")
    report=assess(root,proposal,target,approved_ids,observed_entities,allow_extended=allow_extended)
    require(report["in_local_scope"],"SCOPE_OPERATION_NOT_ENROLLED")
    return report

def modules(context):
    files={"available":False,"operations":[],"reason":"CONFIG_MOUNT_READ_ONLY"}
    if getattr(context,"broker",None):
        from .app import load_options
        active=(context.backups is not None and context.enable_file_checkpoint and context.enable_local_source_review and
                context.enable_source_content_review and context.enable_target_identity_probe and hash_ok(load_options(context.data_root)["file_writer_enrollment"]))
        files={"available":active,"operations":["signed_scalar_revision"] if active else [],
               "reason":"ISOLATED_BROKER_ENROLLED" if active else "ISOLATED_BROKER_REQUIRES_LOCAL_ENROLLMENT"}
    return {"schema":"hadc.companion-adapters.v1","protocol":1,"package_data_is_authority":False,
            "modules":{"inventory":{"available":True,"operations":["read"]},
                       "sources":{"available":context.enable_local_source_review and context.enable_source_content_review and context.enable_target_identity_probe,
                                  "operations":["review","review_yaml_nodes"]},
                       "checkpoint":{"available":bool(context.backups) and context.enable_file_checkpoint,
                                     "operations":["backup_and_verify_preimages"]},
                       "files":files,
                       "native":{"available":False,"operations":[],"reason":"QUALIFIED_ON_AUTHENTICATED_DESKTOP_SESSION"}}}
