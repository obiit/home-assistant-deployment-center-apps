"""File admission for scoped, declarative revisions. The web service can only review.
Policy is local input; package fields cannot declare their own write scope."""
from __future__ import annotations

import re
import ast
import copy
import json
from decimal import Decimal
from pathlib import PurePosixPath
import os
import yaml
from yaml.nodes import MappingNode,ScalarNode,SequenceNode

from .file_bundle_review import canonical, hash_ok, prepare, require
from .file_candidate_review import STR, _nodes, _shape, _read, digest, CREATE_TEMPLATE_PATH
from .source_content_review import graph_sha256,sensitive
from .source_graph_review import discover,components,DIR_FLAGS,read_file,ScopeError,MAX_NODES,MAX_DEPTH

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

# Strict two-branch, binary-state-dependent values. No arbitrary Jinja or
# executable expression; the signed runtime effect carries both branches.
BINARY_INPUT=r"(?:binary_sensor|input_boolean)\.[a-z0-9_]{1,80}"
BINARY_TEST=r"is_state\('("+BINARY_INPUT+r")',\s*'(on|off)'\)"
BINARY_NUMBER=re.compile(r"\{\{\s*("+NUMBER+r")\s+if\s+"+BINARY_TEST+r"\s+else\s+("+NUMBER+r")\s*\}\}\Z",re.ASCII)
BINARY_TEXT=re.compile(r"\{\{\s*'("+TEXT_PART+r")'\s+if\s+"+BINARY_TEST+r"\s+else\s+'("+TEXT_PART+r")'\s*\}\}\Z")

def _template_literal(value):
    require(value.strip()==value and not sensitive(value) and any(c.isalpha() for c in value) and
            value.lower() not in {"unknown","unavailable","none","null","true","false"},"SCOPE_TEXT_RUNTIME_REQUIRED")
    return value

def _binary_value(dep,test,yes,no):
    require(re.fullmatch(BINARY_INPUT,dep,re.ASCII) and test in {"on","off"} and yes[1] is None and no[1] is None and
            yes[0][:2]==no[0][:2] and yes[0][:2] in {"n|","t|"},"SCOPE_BINARY_VALUE_UNQUALIFIED")
    tag=yes[0][0]; a,b=yes[0][2:],no[0][2:]
    if tag=="t":
        _template_literal(a); _template_literal(b)
    require((Decimal(a)!=Decimal(b) if tag=="n" else a!=b),"SCOPE_BINARY_VALUE_UNQUALIFIED")
    if test=="off":a,b=b,a
    return "|".join(("b"+tag,dep,a,b)),dep

def _same_binary_contract(before,after):
    # The binary branch type and dependency are stable over revisions. No
    # conversion from a different expression family under an existing plan.
    if before[0].startswith(("bn|","bt|")) or after[0].startswith(("bn|","bt|")):
        require(before[0].split("|",2)[:2]==after[0].split("|",2)[:2],"SCOPE_BINARY_VALUE_UNQUALIFIED")

def expression(raw, allow_text=False):
    constant=NUMBER_TEMPLATE.fullmatch(raw.strip())
    if constant:return "n|"+constant[1],None
    conditional=BINARY_NUMBER.fullmatch(raw.strip()) if allow_text else None
    if conditional:
        return _binary_value(conditional[2],conditional[3],("n|"+conditional[1],None),("n|"+conditional[4],None))
    if allow_text:
        conditional=BINARY_TEXT.fullmatch(raw.strip())
        if conditional:
            return _binary_value(conditional[2],conditional[3],("t|"+_template_literal(conditional[1]),None),
                                 ("t|"+_template_literal(conditional[4]),None))
        text=TEXT_LITERAL.fullmatch(raw.strip())
        if text:
            return "t|"+_template_literal(text[1]),None
        copy=TEXT_STATE.fullmatch(raw.strip())
        if copy:
            prefix,dep,suffix=copy[1] or "",copy[2],copy[3] or ""
            require(not sensitive(prefix) and not sensitive(suffix),"SCOPE_TEXT_RUNTIME_REQUIRED")
            return "|".join(("u",dep,prefix,suffix)),dep
    measure=STATE_TEMPLATE.fullmatch(raw.strip())
    require(measure is not None,"SCOPE_NUMERIC_RUNTIME_REQUIRED")
    operation={None:"identity","*":"multiply","+":"add","-":"subtract"}[measure[2]]
    return "|".join(("s",measure[1],operation,measure[3] or "0")),measure[1]

# Root attribute must already be published by this exact REST sensor. The
# bounded path selects a numeric leaf through literal object keys and
# fixed small array indices. No dynamic keys, JSONPath or new network call.
REST_FIELD=r"[A-Za-z][A-Za-z0-9_]{0,31}"
REST_INDEX=r"(?:1[0-5]|[0-9])"
REST_ACCESS=r"(?:\."+REST_FIELD+r"|\['"+REST_FIELD+r"'\]|\[\""+REST_FIELD+r"\"\])"
REST_STEP=r"(?:"+REST_ACCESS+r"|\["+REST_INDEX+r"\])"
REST_VALUE=re.compile(r"\{\{\s*value_json(?P<access>"+REST_ACCESS+REST_STEP+r"{0,7})(?:\s*\|\s*float\(0\)"
                      r"(?:\s*(?P<operator>[*+-])\s*(?P<operand>"+NUMBER+r"))?)?\s*\}\}\Z",re.ASCII)
REST_RESERVED=frozenset(("state","entity_id","friendly_name","icon","unit_of_measurement","device_class",
                         "state_class","attribution","entity_picture","restored","assumed_state","supported_features",
                         "last_reset","last_changed","last_updated","last_reported","context","attributes",
                         "items","keys","values","get","update","copy","clear","pop","popitem","setdefault","fromkeys"))

def _rest_value(nodes,path,raw):
    match=REST_VALUE.fullmatch(raw.strip())
    if match is None:return None
    segments=re.findall(REST_FIELD+"|"+REST_INDEX,match["access"],re.ASCII)
    key=segments[0]
    witness=".".join(segments)
    attrs=nodes.get(path+("json_attributes",))
    require(all(segment.lower() not in REST_RESERVED and not sensitive(segment) for segment in segments) and isinstance(attrs,SequenceNode) and
            1<=len(attrs.value)<=32 and all(isinstance(n,ScalarNode) and n.tag==STR for n in attrs.value) and
            len({n.value for n in attrs.value})==len(attrs.value) and sum(n.value==key for n in attrs.value)==1 and
            path+("json_attributes_path",) not in nodes and (path[0],"json_attributes_path") not in nodes,
            "SCOPE_REST_RESPONSE_WITNESS_UNQUALIFIED")
    operation={None:"identity","*":"multiply","+":"add","-":"subtract"}[match["operator"]]
    return "|".join(("r",witness,operation,match["operand"] or "0")),witness

def _rest_coefficients(value):
    _,_,operation,operand=value.split("|")
    n=Decimal(operand)
    return {"identity":(Decimal(1),Decimal(0)),"multiply":(n,Decimal(0)),
            "add":(Decimal(1),n),"subtract":(Decimal(1),-n)}[operation]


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
    if adapter=="REST":
        response=[_rest_value(nodes,path,nodes[state].value) for nodes in (a,b)]
        if any(value is not None for value in response):
            require(all(value is not None for value in response) and response[0][1]==response[1][1] and
                    _rest_coefficients(response[0][0])!=_rest_coefficients(response[1][0]),
                    "SCOPE_REST_RESPONSE_WITNESS_UNQUALIFIED")
            return [identity,response[0][0],response[1][0]]
    values=[expression(nodes[state].value,allow_text=adapter=="TEMPLATE") for nodes in (a,b)]
    _same_binary_contract(*values)
    is_text=[value[0].startswith(("t|","u|","bt|")) for value in values]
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

REST_APPEND_POLICY="EXPLICIT_REST_SENSOR_APPEND_V1"
REST_GRAPHQL_APPEND_POLICY="EXPLICIT_REST_GRAPHQL_SENSOR_APPEND_V1"


def _literal_graphql_query(payload):
    """Strict subset of a single GraphQL query; NOT a guarantee of remote purity.

    No variables, arguments, strings, aliases, directives, fragments, multiple
    operations or Jinja. Parse rather than search for a mutation keyword.
    No request is sent by this check and the original payload is never changed.
    """
    if len(payload)>8192 or any(marker in payload for marker in ("{{","{%","{#")):
        return False
    try:
        # Preserve duplicate keys for an exact, unambiguous single-key envelope.
        envelope=json.loads(payload,object_pairs_hook=lambda pairs:pairs)
    except (ValueError,RecursionError):
        return False
    if not isinstance(envelope,list) or len(envelope)!=1 or not isinstance(envelope[0],tuple) or envelope[0][0]!="query" or not isinstance(envelope[0][1],str):
        return False
    query=envelope[0][1]
    if not re.fullmatch(r"[A-Za-z0-9_{} \t\r\n]+",query,re.ASCII):
        return False
    tokens=re.findall(r"[A-Za-z_][A-Za-z0-9_]*|[{}]|[0-9]+",query,re.ASCII)
    if not tokens or len(tokens)>512:return False
    # Do not silently tokenize an invalid number/name combination.
    if re.sub(r"[ \t\r\n]","",query)!="".join(tokens):return False
    pos=0;fields=0
    def name(t):return re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}",t,re.ASCII) is not None
    if tokens[pos]=="query":
        pos+=1
        if pos<len(tokens) and name(tokens[pos]):pos+=1
    def selection(depth):
        nonlocal pos,fields
        if depth>12 or pos>=len(tokens) or tokens[pos]!="{":return False
        pos+=1;count=0
        while pos<len(tokens) and tokens[pos]!="}":
            if not name(tokens[pos]):return False
            fields+=1;count+=1;pos+=1
            if fields>128:return False
            if pos<len(tokens) and tokens[pos]=="{" and not selection(depth+1):return False
        if count==0 or pos>=len(tokens):return False
        pos+=1
        return True
    return selection(1) and pos==len(tokens)


def rest_append_request_policy(nodes,block):
    method=nodes.get(block+("method",));resource=nodes.get(block+("resource",));ssl=nodes.get(block+("verify_ssl",))
    require(isinstance(resource,ScalarNode) and resource.tag==STR and resource.value.startswith("https://") and
            not any(c.isspace() or c in "{}" for c in resource.value) and
            (ssl is None or isinstance(ssl,ScalarNode) and ssl.tag=="tag:yaml.org,2002:bool" and ssl.value.lower()=="true") and
            not any(block+(key,) in nodes for key in ("resource_template","payload_template","json_attributes_path")),
            "SCOPE_REST_APPEND_REQUEST_UNQUALIFIED")
    payload=nodes.get(block+("payload",))
    if method is None or isinstance(method,ScalarNode) and method.tag==STR and method.value=="GET":
        require(payload is None,"SCOPE_REST_APPEND_REQUEST_UNQUALIFIED")
        return REST_APPEND_POLICY
    headers=nodes.get(block+("headers",))
    content_types=[v for k,v in headers.value if k.value.lower()=="content-type"] if isinstance(headers,MappingNode) else []
    require(isinstance(method,ScalarNode) and method.tag==STR and method.value=="POST" and
            isinstance(payload,ScalarNode) and payload.tag==STR and _literal_graphql_query(payload.value) and
            len(content_types)==1 and isinstance(content_types[0],ScalarNode) and content_types[0].tag==STR and
            content_types[0].value.lower()=="application/json","SCOPE_REST_APPEND_REQUEST_UNQUALIFIED")
    return REST_GRAPHQL_APPEND_POLICY


def rest_append_effects(old,new):
    """One appended sensor in an existing GET or literal GraphQL query block; exact inverse for RESTORE.

    This is entity presence, not file absence. All other semantic nodes,
    including the request and all existing sensors, must be identical.
    """
    a,b=(_nodes(data.decode("utf-8-sig")) for data in (old,new))
    changed=[p for p in set(a)&set(b) if len(p)==2 and type(p[0]) is int and p[1]=="sensor" and
             isinstance(a[p],SequenceNode) and isinstance(b[p],SequenceNode) and len(a[p].value)!=len(b[p].value)]
    if len(changed)!=1:return None
    path=changed[0]; reverse=len(a[path].value)>len(b[path].value)
    if reverse:a,b=b,a
    index=len(a[path].value); added=path+(index,)
    require(1<=index<32 and len(b[path].value)==index+1,"SCOPE_REST_APPEND_UNQUALIFIED")
    before={p:_shape(n) for p,n in a.items() if p!=path}
    after={p:_shape(n) for p,n in b.items() if p!=path and p[:len(added)]!=added}
    require(before==after,"SCOPE_REST_APPEND_UNQUALIFIED")
    block=(path[0],)
    rest_append_request_policy(a,block)
    definition=b[added]; fields={"name","unique_id","value_template","json_attributes"}
    require(isinstance(definition,MappingNode) and {k.value for k,_ in definition.value}==fields and
            all(isinstance(b[added+(k,)],ScalarNode) and b[added+(k,)].tag==STR for k in ("name","unique_id","value_template")),
            "SCOPE_REST_APPEND_UNQUALIFIED")
    name,uid,raw=(b[added+(k,)].value for k in ("name","unique_id","value_template"))
    require(1<=len(name)<=100 and name.strip()==name and re.fullmatch(r"[A-Za-zÅÄÖåäö0-9 _.-]+",name) and
            UNIQUE_ID.fullmatch(uid) and not sensitive(name) and not sensitive(uid),"SCOPE_REST_APPEND_UNQUALIFIED")
    value=_rest_value(b,added,raw)
    require(value is not None,"SCOPE_REST_APPEND_UNQUALIFIED")
    root=value[1].split(".")[0];attrs=b[added+("json_attributes",)]
    require(len(attrs.value)==1 and attrs.value[0].value==root,"SCOPE_REST_APPEND_UNQUALIFIED")
    # The response root must already be published in this exact request block.
    require(any(isinstance((sibling:=a.get(path+(i,"json_attributes"))),SequenceNode) and
                any(isinstance(n,ScalarNode) and n.tag==STR and n.value==root for n in sibling.value) and
                path+(i,"json_attributes_path") not in a for i in range(index)),"SCOPE_REST_APPEND_UNQUALIFIED")
    row=["rest:"+uid,"absent",value[0]]
    if reverse:row[1],row[2]=row[2],row[1]
    return path,[row]


def yaml_node_effects(old,new,adapter):
    """Qualify the complete semantic diff, including subtree edits.

    Node paths and hashes were verified by the existing materializer. Here we
    independently prove that every changed leaf has an observable runtime
    contract, and forbid any identity, trigger, service or dependency change.
    Symmetric for selective restoration from the journaled before-image.
    """
    from yaml.nodes import MappingNode
    require(adapter in {"TEMPLATE","REST"},"SCOPE_EXECUTABLE_OR_ADAPTER_UNQUALIFIED")
    if adapter=="REST":
        append=rest_append_effects(old,new)
        if append is not None:return append[1]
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
    # Attribute read: state.get("sensor.entity.root")["key"][0].
    # The leaf must later be witnessed as an actual JSON number in HA.
    # Only literal subscripts; no evaluation or collection traversal here.
    segments=[]
    while isinstance(read,ast.Subscript):
        key=read.slice
        require(len(segments)<7 and isinstance(key,ast.Constant) and
                (type(key.value) is str and re.fullmatch(REST_FIELD,key.value,re.ASCII) or
                 type(key.value) is int and re.fullmatch(REST_INDEX,ast.get_source_segment(text,key) or "",re.ASCII)),
                "SCOPE_PYSCRIPT_ATTRIBUTE_UNQUALIFIED")
        segments.insert(0,str(key.value));read=read.value
    require(isinstance(read,ast.Call) and isinstance(read.func,ast.Attribute) and read.func.attr=="get" and
            isinstance(read.func.value,ast.Name) and read.func.value.id=="state" and len(read.args)==1 and
            not read.keywords and isinstance(read.args[0],ast.Constant) and type(read.args[0].value) is str,"SCOPE_EDIT_UNQUALIFIED")
    dep=read.args[0].value
    attribute=re.fullmatch(r"((?:input_number|sensor)\.[a-z0-9_]{1,80})\.("+REST_FIELD+r")",dep,re.ASCII)
    if attribute:
        entity,root=attribute.groups();segments.insert(0,root)
        require(all(segment.lower() not in REST_RESERVED and not sensitive(segment) for segment in segments),
                "SCOPE_PYSCRIPT_ATTRIBUTE_UNQUALIFIED")
        return "|".join(("a",entity,".".join(segments),operation,operand)),entity
    require(not segments and re.fullmatch(r"(?:input_number|sensor)\.[a-z0-9_]{1,80}",dep,re.ASCII),"SCOPE_EDIT_UNQUALIFIED")
    return "|".join(("s",dep,operation,operand)),dep


# Explicit full attribute publication: static JSON-compatible literals only.
# Pyscript new_attributes replaces the entire attribute dictionary. Preserve
# the root keys across revisions; runtime must match the complete dictionary.
# No execution, dynamic collection evaluation, metadata, or new dependency.
def _pyscript_structured(node,text):
    budget=256
    def parse(value,depth):
        nonlocal budget
        budget-=1
        require(budget>=0 and depth<=6,"SCOPE_PYSCRIPT_STRUCTURED_UNQUALIFIED")
        if isinstance(value,ast.Dict):
            require(len(value.keys)<=16,"SCOPE_PYSCRIPT_STRUCTURED_UNQUALIFIED")
            result={}
            for key,child in zip(value.keys,value.values,strict=True):
                require(isinstance(key,ast.Constant) and type(key.value) is str and
                        re.fullmatch(REST_FIELD,key.value,re.ASCII) and key.value.lower() not in REST_RESERVED and
                        not sensitive(key.value) and key.value not in result,"SCOPE_PYSCRIPT_STRUCTURED_UNQUALIFIED")
                result[key.value]=parse(child,depth+1)
            return result
        if isinstance(value,ast.List):
            require(len(value.elts)<=16,"SCOPE_PYSCRIPT_STRUCTURED_UNQUALIFIED")
            return [parse(child,depth+1) for child in value.elts]
        if isinstance(value,ast.Constant):
            if value.value is None or type(value.value) is bool:return value.value
            if type(value.value) is str:
                require((value.value=="" or re.fullmatch(TEXT_PART,value.value)) and value.value.strip()==value.value and
                        not sensitive(value.value),"SCOPE_PYSCRIPT_STRUCTURED_UNQUALIFIED")
                return value.value
        literal=ast.get_source_segment(text,value) or ""
        require(isinstance(value,(ast.Constant,ast.UnaryOp)) and re.fullmatch(r"-?(?:0|[1-9][0-9]{0,5})",literal,re.ASCII),
                "SCOPE_PYSCRIPT_STRUCTURED_UNQUALIFIED")
        return int(literal)
    require(isinstance(node,ast.Dict) and 1<=len(node.keys)<=8,"SCOPE_PYSCRIPT_STRUCTURED_UNQUALIFIED")
    return parse(node,0)


def _structured_effect(state,attributes):
    require(state[1] is None and state[0].startswith(("n|","t|")),"SCOPE_PYSCRIPT_STRUCTURED_UNQUALIFIED")
    payload=canonical({"state":state[0],"attributes":attributes})
    require(len(payload)<=4096,"SCOPE_PYSCRIPT_STRUCTURED_UNQUALIFIED")
    return "j|"+payload.decode("ascii"),None


def _pyscript_contract(path,raw):
    module=PYSCRIPT_FILE.fullmatch(path)
    require(module is not None,"SCOPE_EXECUTABLE_OR_ADAPTER_UNQUALIFIED")
    try:
        text=raw.decode("utf-8-sig"); tree=ast.parse(text)
    except (UnicodeError,SyntaxError,ValueError,RecursionError):
        require(False,"SCOPE_EDIT_UNQUALIFIED")
    require(1<=len(tree.body)<=32,"SCOPE_EDIT_UNQUALIFIED")
    outputs={}
    # The value evaluator below is an AST-to-effect translator, never an
    # interpreter of arbitrary Python. Helpers only produce values from the
    # established wire grammar. No imports, side effects or recursive calls.
    reserved={"state","float","time_trigger","state_trigger","task","log","service","event","pyscript","range","int","str","bool",
              "eval","exec","compile","open","getattr","setattr","delattr","globals","locals","vars","dir","input","breakpoint",
              "help","memoryview","type","object","os","sys","subprocess","socket","requests","urllib","pathlib","hass","builtins","importlib"}
    function_names=set()
    helpers={}
    used_helpers=set()
    budget=2048
    def local_name(name):
        return re.fullmatch(r"[a-z][a-z0-9_]{0,47}",name,re.ASCII) and name not in reserved
    def plain_args(fn):
        args=fn.args
        require(not (args.posonlyargs or args.kwonlyargs or args.vararg or args.kwarg or args.defaults or
                     args.kw_defaults or fn.returns or fn.type_comment or getattr(fn,"type_params",[]) or
                     any(arg.annotation or arg.type_comment for arg in args.args)),"SCOPE_EDIT_UNQUALIFIED")
        names=tuple(arg.arg for arg in args.args)
        require(len(names)<=4 and len(set(names))==len(names) and
                all(local_name(n) and n not in function_names for n in names),"SCOPE_EDIT_UNQUALIFIED")
        return names
    def binary_test(test):
        require(isinstance(test,ast.Compare) and len(test.ops)==len(test.comparators)==1 and
                isinstance(test.ops[0],ast.Eq) and isinstance(test.comparators[0],ast.Constant) and
                type(test.comparators[0].value) is str,"SCOPE_BINARY_VALUE_UNQUALIFIED")
        read=test.left
        require(isinstance(read,ast.Call) and isinstance(read.func,ast.Attribute) and read.func.attr=="get" and
                isinstance(read.func.value,ast.Name) and read.func.value.id=="state" and len(read.args)==1 and
                not read.keywords and isinstance(read.args[0],ast.Constant) and type(read.args[0].value) is str and
                re.fullmatch(BINARY_INPUT,read.args[0].value,re.ASCII) and test.comparators[0].value in {"on","off"},
                "SCOPE_BINARY_VALUE_UNQUALIFIED")
        return read.args[0].value,test.comparators[0].value
    def value_of(node,bindings,used,allowed,depth=0):
        nonlocal budget
        budget-=1
        require(budget>=0 and depth<=24,"SCOPE_PYSCRIPT_VALUE_LIMIT")
        if isinstance(node,ast.Name):
            require(node.id in bindings,"SCOPE_EDIT_UNQUALIFIED")
            used.add(node.id)
            return bindings[node.id]
        if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id in helpers:
            name=node.func.id
            require(name in allowed and not node.keywords,"SCOPE_EDIT_UNQUALIFIED")
            fn,names,earlier=helpers[name]
            require(len(node.args)==len(names),"SCOPE_EDIT_UNQUALIFIED")
            args=[value_of(arg,bindings,used,allowed,depth+1) for arg in node.args]
            inner=dict(zip(names,args,strict=True)); consumed=set()
            result=helper_result(fn.body,inner,consumed,earlier,depth+1)
            require(consumed==set(inner),"SCOPE_EDIT_UNQUALIFIED")
            used_helpers.add(name)
            return result
        if isinstance(node,ast.IfExp):
            dep,test=binary_test(node.test)
            return _binary_value(dep,test,value_of(node.body,bindings,used,allowed,depth+1),
                                 value_of(node.orelse,bindings,used,allowed,depth+1))
        if isinstance(node,ast.BinOp):
            operation={ast.Add:"add",ast.Sub:"subtract",ast.Mult:"multiply"}.get(type(node.op))
            require(operation is not None,"SCOPE_EDIT_UNQUALIFIED")
            left=value_of(node.left,bindings,used,allowed,depth+1)
            right=value_of(node.right,bindings,used,allowed,depth+1)
            # Keep the existing single numeric operation representation. Do
            # not algebraically collapse floating point chains or discard a
            # state dependency, which would change activation semantics.
            require(right[0].startswith("n|") and right[1] is None,"SCOPE_EDIT_UNQUALIFIED")
            operand=right[0][2:]
            if left[1] is not None:
                if left[0].startswith("a|"):
                    parts=left[0].split("|")
                    require(parts[3:]==["identity","0"],"SCOPE_EDIT_UNQUALIFIED")
                    return "|".join((*parts[:3],operation,operand)),left[1]
                require(left[0]=="s|"+left[1]+"|identity|0","SCOPE_EDIT_UNQUALIFIED")
                return "|".join(("s",left[1],operation,operand)),left[1]
            # Integer-only constant arithmetic is exactly representable. No
            # floating-point folding or implicit text-to-number conversions.
            require(left[0].startswith("n|") and all(re.fullmatch(r"-?(?:0|[1-9][0-9]{0,5})",v,re.ASCII)
                    for v in (left[0][2:],operand)),"SCOPE_EDIT_UNQUALIFIED")
            a,b=int(left[0][2:]),int(operand)
            result=str(a+b if operation=="add" else a-b if operation=="subtract" else a*b)
            require(re.fullmatch(NUMBER,result,re.ASCII),"SCOPE_EDIT_UNQUALIFIED")
            return "n|"+result,None
        return _pyscript_expr(node,text)
    def assign(stmt,bindings,used,allowed,depth=0):
        require(isinstance(stmt,ast.Assign) and len(stmt.targets)==1 and isinstance(stmt.targets[0],ast.Name) and
                local_name(stmt.targets[0].id) and stmt.targets[0].id not in bindings and
                stmt.targets[0].id not in function_names and stmt.type_comment is None,"SCOPE_EDIT_UNQUALIFIED")
        bindings[stmt.targets[0].id]=value_of(stmt.value,bindings,used,allowed,depth+1)
    def plain_return(statements,bindings,used,allowed,depth):
        require(1<=len(statements)<=16 and isinstance(statements[-1],ast.Return) and
                statements[-1].value is not None,"SCOPE_EDIT_UNQUALIFIED")
        for stmt in statements[:-1]:
            assign(stmt,bindings,used,allowed,depth+1)
        return value_of(statements[-1].value,bindings,used,allowed,depth+1)
    def helper_result(statements,bindings,used,allowed,depth):
        # Only a single terminal two-way branch. Both branches are analyzed,
        # with separate single-assignment bindings, never executed. A bare
        # if followed by return is equivalent to an explicit else return.
        require(1<=len(statements)<=16 and depth<=24,"SCOPE_EDIT_UNQUALIFIED")
        branch_index=next((i for i,stmt in enumerate(statements) if isinstance(stmt,ast.If)),None)
        if branch_index is None:
            return plain_return(statements,bindings,used,allowed,depth)
        branch=statements[branch_index]
        tail=statements[branch_index+1:]
        require((bool(branch.orelse) and not tail) or (not branch.orelse and len(tail)==1 and
                isinstance(tail[0],ast.Return)),"SCOPE_EDIT_UNQUALIFIED")
        for stmt in statements[:branch_index]:
            assign(stmt,bindings,used,allowed,depth+1)
        dep,test=binary_test(branch.test)
        results=[]
        for body in (branch.body,branch.orelse or tail):
            inner=dict(bindings); consumed=set()
            results.append(plain_return(body,inner,consumed,allowed,depth+1))
            require(set(inner)-set(bindings)<=consumed,"SCOPE_EDIT_UNQUALIFIED")
            used.update(consumed & set(bindings))
        return _binary_value(dep,test,*results)
    def publication(stmt,bindings,used,locals_allowed):
        require(isinstance(stmt,ast.Expr) and isinstance(stmt.value,ast.Call),"SCOPE_EDIT_UNQUALIFIED")
        call=stmt.value
        require(isinstance(call.func,ast.Attribute) and call.func.attr=="set" and
                isinstance(call.func.value,ast.Name) and call.func.value.id=="state" and
                len(call.args)==2 and isinstance(call.args[0],ast.Constant) and
                type(call.args[0].value) is str,"SCOPE_EDIT_UNQUALIFIED")
        require(not call.keywords or (locals_allowed and len(call.keywords)==1 and call.keywords[0].arg=="new_attributes"),
                "SCOPE_PYSCRIPT_STRUCTURED_UNQUALIFIED")
        entity=call.args[0].value
        require(re.fullmatch(r"pyscript\.[a-z][a-z0-9_]{0,79}",entity,re.ASCII) and
                (entity=="pyscript."+module[1] or entity.startswith("pyscript."+module[1]+"_")),"SCOPE_EDIT_UNQUALIFIED")
        value=call.args[1]
        effect=value_of(value,bindings,used,helpers.keys()) if locals_allowed or isinstance(value,ast.IfExp) else _pyscript_expr(value,text)
        if call.keywords:
            effect=_structured_effect(effect,_pyscript_structured(call.keywords[0].value,text))
        return entity,effect
    def branch_publications(body,bindings,used):
        require(1<=len(body)<=32,"SCOPE_EDIT_UNQUALIFIED")
        inner=dict(bindings); consumed=set(); emitted={}
        for stmt in body:
            if isinstance(stmt,ast.Assign):
                assign(stmt,inner,consumed,helpers.keys())
                continue
            entity,value=publication(stmt,inner,consumed,True)
            require(entity not in emitted,"SCOPE_EDIT_UNQUALIFIED")
            emitted[entity]=value
        require(emitted and set(inner)-set(bindings)<=consumed,"SCOPE_EDIT_UNQUALIFIED")
        used.update(consumed & set(bindings))
        return emitted
    def table_publications(stmt,bindings,used):
        # Static expansion of literal rows, not execution of Python. The
        # runtime loop must publish one explicit module-owned entity per row.
        # No arbitrary iteration, unpacking, dynamic targets, mutation or
        # side effects. Keep the existing scalar wire and identity checks.
        require(isinstance(stmt.target,ast.Tuple) and 2<=len(stmt.target.elts)<=4 and
                all(isinstance(n,ast.Name) for n in stmt.target.elts) and
                isinstance(stmt.iter,(ast.List,ast.Tuple)) and 1<=len(stmt.iter.elts)<=16 and
                not stmt.orelse and stmt.type_comment is None and len(stmt.body)==1,
                "SCOPE_PYSCRIPT_TABLE_UNQUALIFIED")
        names=tuple(n.id for n in stmt.target.elts)
        require(len(set(names))==len(names) and all(local_name(n) and n not in bindings and
                n not in function_names for n in names),"SCOPE_PYSCRIPT_TABLE_UNQUALIFIED")
        body=stmt.body[0]
        require(isinstance(body,ast.Expr) and isinstance(body.value,ast.Call) and
                len(body.value.args)==2 and not body.value.keywords and isinstance(body.value.args[0],ast.Name) and
                body.value.args[0].id==names[0],"SCOPE_PYSCRIPT_TABLE_UNQUALIFIED")
        # Substitution is only on load names. The original source locations
        # of row literals are retained for the strict numeric lexical grammar.
        class Substitute(ast.NodeTransformer):
            def __init__(self,row):
                self.row=row; self.consumed=set()
            def visit_Name(self,node):
                if isinstance(node.ctx,ast.Load) and node.id in self.row:
                    self.consumed.add(node.id)
                    return copy.deepcopy(self.row[node.id])
                return node
        result=[]
        for row in stmt.iter.elts:
            require(isinstance(row,(ast.List,ast.Tuple)) and len(row.elts)==len(names),
                    "SCOPE_PYSCRIPT_TABLE_UNQUALIFIED")
            for i,node in enumerate(row.elts):
                is_text=isinstance(node,ast.Constant) and type(node.value) is str
                is_number=(isinstance(node,(ast.Constant,ast.UnaryOp)) and
                           re.fullmatch(NUMBER,ast.get_source_segment(text,node) or "",re.ASCII))
                require(is_text or (i>0 and is_number),"SCOPE_PYSCRIPT_TABLE_UNQUALIFIED")
            sub=Substitute(dict(zip(names,row.elts,strict=True)))
            expanded=sub.visit(copy.deepcopy(body))
            require(sub.consumed==set(names),"SCOPE_PYSCRIPT_TABLE_UNQUALIFIED")
            result.append(publication(expanded,bindings,used,True))
        return result
    def publish(statements, *, locals_allowed=False):
        require(1<=len(statements)<=32,"SCOPE_EDIT_UNQUALIFIED")
        emitted=[]; bindings={}; used=set()
        def record(entity,value):
            require(entity not in outputs and len(outputs)<32,"SCOPE_EDIT_UNQUALIFIED")
            outputs[entity]=value
            emitted.append(entity)
        for index,stmt in enumerate(statements):
            if locals_allowed and isinstance(stmt,ast.Assign):
                assign(stmt,bindings,used,helpers.keys())
                continue
            if locals_allowed and isinstance(stmt,ast.For):
                require(index==len(statements)-1,"SCOPE_PYSCRIPT_TABLE_UNQUALIFIED")
                for entity,value in table_publications(stmt,bindings,used):
                    record(entity,value)
                continue
            if locals_allowed and isinstance(stmt,ast.If):
                require(index==len(statements)-1 and stmt.orelse,"SCOPE_EDIT_UNQUALIFIED")
                dep,test=binary_test(stmt.test)
                yes=branch_publications(stmt.body,bindings,used)
                no=branch_publications(stmt.orelse,bindings,used)
                require(tuple(yes)==tuple(no),"SCOPE_PYSCRIPT_BRANCH_OUTPUT_CHANGED")
                for entity in yes:
                    record(entity,_binary_value(dep,test,yes[entity],no[entity]))
                continue
            record(*publication(stmt,bindings,used,locals_allowed))
        require(emitted and used==set(bindings),"SCOPE_EDIT_UNQUALIFIED")
        return tuple(emitted)
    # Existing top-level publications retain their original contract.
    if all(isinstance(stmt,ast.Expr) for stmt in tree.body):
        publish(tree.body)
        require(not any(value[0].startswith("a|") for value in outputs.values()),"SCOPE_PYSCRIPT_STARTUP_REQUIRED")
        return module[1],outputs,("top-level",)
    # Up to eight pure helpers before up to eight startup publishers.
    # Earlier-helper-only calls make the call graph acyclic by construction.
    # Helper identity, parameter order and publisher contract are preserved
    # on both directions of a revision. No unused helper or argument.
    require(1<=len(tree.body)<=16 and all(isinstance(fn,ast.FunctionDef) for fn in tree.body),"SCOPE_EDIT_UNQUALIFIED")
    function_names={fn.name for fn in tree.body}
    require(len(function_names)==len(tree.body) and all(re.fullmatch(r"[a-z][a-z0-9_]{0,47}",n,re.ASCII) and n not in {"state","float","time_trigger","state_trigger"} for n in function_names),"SCOPE_EDIT_UNQUALIFIED")
    contracts=[]
    publishers=0
    for fn in tree.body:
        names=plain_args(fn)
        if not fn.decorator_list:
            require(publishers==0 and len(helpers)<8 and local_name(fn.name) and 1<=len(fn.body)<=16 and
                    isinstance(fn.body[-1],(ast.Return,ast.If)),"SCOPE_EDIT_UNQUALIFIED")
            helpers[fn.name]=(fn,names,frozenset(helpers))
            contracts.append(("pure-helper",fn.name,names))
            continue
        publishers+=1
        require(publishers<=8 and not names,"SCOPE_EDIT_UNQUALIFIED")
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
        # Attribute changes must trigger on the actual root attribute, not
        # merely the entity state. The signed dependency inventory still
        # retains the owning entity ID for cross-source/removal checks.
        deps={value[1]+"."+value[0].split("|")[2].split(".")[0] if value[0].startswith("a|") else value[1]
              for entity in emitted for value in (outputs[entity],) if value[1] is not None}
        if "state_trigger" in decorators:
            watched=decorators["state_trigger"]
            require(len(watched)==len(set(watched)) and set(watched)==deps,"SCOPE_PYSCRIPT_TRIGGER_UNQUALIFIED")
        # Preserve entry point, decorator order, trigger identities and
        # disjoint outputs per function across both APPLY and RESTORE.
        contracts.append(("triggered",fn.name,tuple(decorators.items()),emitted))
    require(publishers>0 and used_helpers==set(helpers),"SCOPE_EDIT_UNQUALIFIED")
    return module[1],outputs,tuple(contracts)


def pyscript_outputs(path,raw):
    module,outputs,_=_pyscript_contract(path,raw)
    return module,outputs


def pyscript_effects(path,old,new):
    module,a,old_contract=_pyscript_contract(path,old)
    _,b,new_contract=_pyscript_contract(path,new)
    require(old_contract==new_contract,"SCOPE_EDIT_UNQUALIFIED")
    require(a.keys()==b.keys() and a!=b and all(a[k][1]==b[k][1] for k in a),"SCOPE_EDIT_UNQUALIFIED")
    for entity in a:
        _same_binary_contract(a[entity],b[entity])
        before,after=a[entity][0],b[entity][0]
        if before.startswith("a|") or after.startswith("a|"):
            require(before.split("|")[:3]==after.split("|")[:3],"SCOPE_PYSCRIPT_ATTRIBUTE_UNQUALIFIED")
        if before.startswith("j|") or after.startswith("j|"):
            require(before.startswith("j|") and after.startswith("j|"),"SCOPE_PYSCRIPT_STRUCTURED_UNQUALIFIED")
            original,candidate=json.loads(before[2:]),json.loads(after[2:])
            require(original["state"][:2]==candidate["state"][:2] and
                    original["attributes"].keys()==candidate["attributes"].keys(),"SCOPE_PYSCRIPT_STRUCTURED_UNQUALIFIED")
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
            rows=yaml_node_effects(old,new,adapter)
            if adapter=="REST" and any("absent" in row[1:3] for row in rows):
                append=rest_append_effects(old,new)
                require(append is not None and len(op["edits"])==1 and tuple(op["edits"][0]["node_path"])==append[0],
                        "SCOPE_REST_APPEND_UNQUALIFIED")
            result.extend(rows);continue
        require(op["operation"]=="EDIT_TEMPLATE_SCALARS","SCOPE_EXECUTABLE_OR_ADAPTER_UNQUALIFIED")
        # Scalar and generic node operations must describe the same semantic
        # before/after contract that is reconstructed from the signed journal.
        # In particular, a formatting-only/no-op edit must not poison history.
        for edit in op["edits"]:
            path=tuple(edit["node_path"])
            require(edit["operation"]=="REPLACE_SCALAR" and sensor_path(path[:-1]) and
                    path[-1]==("state" if adapter=="TEMPLATE" else "value_template"),"SCOPE_TEMPLATE_STATE_REQUIRED")
        rows=yaml_node_effects(old,new,adapter)
        require(len(rows)==len(op["edits"]) and all(len(row)==3 for row in rows),"SCOPE_EDIT_UNQUALIFIED")
        result.extend(rows)
    result.sort(key=lambda row:row[0])
    require(1<=len(result)<=32 and len({row[0] for row in result})==len(result),"SCOPE_RUNTIME_NOT_UNIQUE")
    return result

def literal_yaml_uids(raw):
    """Identity-only, bounded traversal of already observed YAML bytes.

    Unlike an edit materializer, this may inspect harmless acyclic aliases
    and empty unrelated documents. It never constructs YAML objects, follows
    secret references or resolves opaque unique_id values as literal strings.
    """
    try:
        doc=yaml.compose(raw.decode("utf-8-sig"),Loader=yaml.SafeLoader)
    except (yaml.YAMLError,UnicodeError,RecursionError):
        from .file_candidate_review import CandidateError
        raise CandidateError("SCOPE_GRAPH_INCOMPLETE") from None
    remaining=MAX_NODES
    def walk(node,depth,ancestors):
        nonlocal remaining
        if node is None:return
        remaining-=1
        require(remaining>=0 and depth<=MAX_DEPTH and id(node) not in ancestors,"SCOPE_GRAPH_INCOMPLETE")
        ancestry=ancestors|{id(node)}
        if isinstance(node,MappingNode):
            for k,v in node.value:
                if isinstance(k,ScalarNode) and k.tag==STR and k.value=="unique_id":
                    require(isinstance(v,ScalarNode) and not v.tag.startswith("!"),"SCOPE_RUNTIME_IDENTITY_UNCONFIRMED")
                    yield v.value
                yield from walk(v,depth+1,ancestry)
        elif isinstance(node,SequenceNode):
            for child in node.value:yield from walk(child,depth+1,ancestry)
    yield from walk(doc,0,frozenset())


def verify_runtime_sources(root, files, effects, expected_graph=None):
    """Check every reachable YAML candidate for conflicting explicit identities.

    Graph scope is a heuristic, not evidence that OTHER cannot own a sensor
    (e.g. labelled integration keys or package wrappers). Count any matching
    literal unique_id conservatively, without loading secrets or executing YAML.
    HA registry and actual runtime checks remain independent requirements.
    """
    graph=discover(root)
    require(expected_graph is None or graph_sha256(graph)==expected_graph,"SCOPE_GRAPH_CHANGED")
    require(not [row for row in graph["issues"] if not (row.get("code")=="PYSCRIPT_DIRECTORY_NOT_OBSERVED" and row.get("source")=="pyscript")],"SCOPE_GRAPH_INCOMPLETE")
    wanted={r[0] for r in effects}
    counts=dict.fromkeys(wanted,0)
    selected={row[1]:row[3] for row in files if row[3] is not None}
    absent={row[0] for row in effects if row[1]=='absent'}
    pyscript_wanted={r[0].split(":",2)[2]:r[0] for r in effects if r[0].startswith("pyscript:")}
    require(len(pyscript_wanted)==sum(r[0].startswith("pyscript:") for r in effects),"SCOPE_RUNTIME_NOT_UNIQUE")
    yaml_wanted={k for k in wanted if not k.startswith("pyscript:")}
    observed=set()
    fd=os.open(root,DIR_FLAGS)
    try:
        for entry in graph["files"]:
            scopes=set(entry["scopes"])
            path=entry["path"]
            def read_bound():
                raw=read_file(fd,path)
                require(digest(raw)==entry["sha256"] and (path not in selected or raw==selected[path]),"SCOPE_GRAPH_CHANGED")
                return raw
            if "PYSCRIPT_CANDIDATE" in scopes:
                if not pyscript_wanted:continue
                raw=read_bound()
                if path in selected:
                    module,outputs=pyscript_outputs(path,raw)
                    observed.add(path)
                    for entity in outputs:
                        identity="pyscript:"+module+":"+entity
                        require(identity in wanted,"SCOPE_RUNTIME_IDENTITY_UNCONFIRMED")
                        counts[identity]+=1
                else:
                    # Reject any explicit cross-file reference to a selected
                    # output (including reads). Not a dynamic-code sandbox.
                    text=raw.decode("utf-8-sig")
                    require(not any(entity in text for entity in pyscript_wanted),"SCOPE_RUNTIME_IDENTITY_UNCONFIRMED")
                continue
            if not yaml_wanted:continue
            raw=read_bound()
            if path in selected:observed.add(path)
            for uid in literal_yaml_uids(raw):
                # Deliberately do not infer integration ownership from the
                # graph's candidate scope. This may block an unrelated UID
                # with the same spelling; never treat it as proven disjoint.
                if uid in yaml_wanted:counts[uid]+=1
                if "rest:"+uid in yaml_wanted:counts["rest:"+uid]+=1
        require(set(selected)==observed and all(v==(0 if key in absent else 1) for key,v in counts.items()),"SCOPE_RUNTIME_IDENTITY_UNCONFIRMED")
        require(discover(root)==graph,"SCOPE_GRAPH_CHANGED")
    finally:os.close(fd)

def effect_dependencies(effects):
    return {value.split("|")[1] for row in effects for value in row[1:3] if value.startswith(("s|","u|","bn|","bt|","a|"))}

def scope_digest(target, identities):
    require(hash_ok(target) and 1 <= len(identities) <= 8 and all(hash_ok(v) for v in identities)
            and len(set(identities))==len(identities), "SCOPE_LOCAL_IDENTITIES_INVALID")
    return digest(canonical({"target":target,"sources":sorted(identities),"policy":"template-scalar.v1"}))

def direct_template_owner(root,graph,path,adapter="TEMPLATE"):
    """Prove a direct list include at the root or in an inline HA package.

    Only exact configuration.yaml paths, not inferred nested package ownership.
    No changes to the confined writer path policy or the source graph schema.
    """
    fd=os.open(root,DIR_FLAGS)
    try:
        raw=read_file(fd,"configuration.yaml")
        root_entry=next((e for e in graph["files"] if e["path"]=="configuration.yaml"),None)
        require(root_entry is not None and digest(raw)==root_entry["sha256"],"SCOPE_INCLUDE_OWNER_UNPROVEN")
        nodes=_nodes(raw.decode("utf-8-sig"))
        require(isinstance(nodes.get(()),MappingNode),"SCOPE_INCLUDE_OWNER_UNPROVEN")
        edges=[e for e in graph["includes"] if e["to"]==path]
        require(len(edges)==1 and edges[0]["from"]=="configuration.yaml" and edges[0]["scope_candidate"]==adapter,
                "SCOPE_INCLUDE_OWNER_UNPROVEN")
        edge=edges[0]
        def qualified_key(key):
            return key==(adapter.lower(),) or (len(key)==4 and key[:2]==("homeassistant","packages") and
                isinstance(key[2],str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}",key[2],re.ASCII) is not None and
                key[3]==adapter.lower() and all(isinstance(nodes.get(key[:i]),MappingNode) for i in (1,2,3)))
        entries=[v for k,v in nodes.items() if qualified_key(k) and isinstance(v,ScalarNode) and
                 v.tag==edge["tag"] and v.start_mark.line+1==edge["line"]]
        require(len(entries)==1,"SCOPE_INCLUDE_OWNER_UNPROVEN")
        node=entries[0]
        value=node.value if node.tag=="!include" else node.value.removesuffix("/")
        components(value)
        if node.tag=="!include":
            require(path==value,"SCOPE_INCLUDE_OWNER_UNPROVEN")
            members=[path]
        else:
            require(node.tag=="!include_dir_merge_list" and path.startswith(value+"/") and path.endswith(".yaml"),"SCOPE_INCLUDE_OWNER_UNPROVEN")
            related=[e for e in graph["includes"] if e["from"]=="configuration.yaml" and e["line"]==edge["line"]]
            members=[e["to"] for e in related]
            require(len(members)==len(set(members)) and path in members and all(e["tag"]==node.tag and e["scope_candidate"]==adapter for e in related) and
                    all(m.startswith(value+"/") and m.endswith(".yaml") for m in members),"SCOPE_INCLUDE_OWNER_UNPROVEN")
        hashes={e["path"]:e["sha256"] for e in graph["files"]}
        for member in members:
            data=read_file(fd,member)
            require(digest(data)==hashes.get(member),"SCOPE_INCLUDE_OWNER_UNPROVEN")
            loaded=yaml.compose(data.decode("utf-8-sig"),Loader=yaml.SafeLoader)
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
    # Use exactly the broker's semantic and OS-path boundaries in the read-only
    # assessment. The preview still grants no local enrollment or write rights.
    from .isolated_broker import scope_path
    items=[]; rows=[]; all_effects=[]
    for op,candidate in zip(proposal["files"],bundle.candidates,strict=True):
        binding=candidate.binding
        kind=op["operation"]
        if kind=='CREATE_TEMPLATE_FILE':
            require(allow_extended is True,'SCOPE_EXTENDED_ADAPTERS_NOT_ENABLED')
            create_template_owner(root,graph,binding.relative_path)
        else:
            require(binding.scope not in {"REST","PYSCRIPT_CANDIDATE"} or allow_extended is True,"SCOPE_EXTENDED_ADAPTERS_NOT_ENABLED")
            require((kind in {"EDIT_TEMPLATE_SCALARS","REPLACE_YAML_NODES"} and binding.scope in {"TEMPLATE","REST"}) or
                    (kind=="REPLACE_PYSCRIPT" and binding.scope=="PYSCRIPT_CANDIDATE"),"SCOPE_EXECUTABLE_OR_ADAPTER_UNQUALIFIED")
            if binding.scope!="PYSCRIPT_CANDIDATE":direct_template_owner(root,graph,binding.relative_path,binding.scope)
        require(scope_path(binding.relative_path),"REVISION_OS_SCOPE_UNAVAILABLE")
        row=(op["source_id_sha256"],binding.relative_path,binding.scope,_read(root,binding),candidate.candidate_bytes)
        try:
            effects=runtime_effects([row],proposal)
        except Exception as error:
            from .file_candidate_review import CandidateError
            if not isinstance(error,CandidateError):raise
            # Keep candidate-only review for unsupported effects. Preserve
            # precise codes for dependency and identity conflicts.
            if str(error) in {"SCOPE_DEPENDENCY_CHANGED","SCOPE_RUNTIME_IDENTITY_UNCONFIRMED","SCOPE_RUNTIME_NOT_UNIQUE"}:raise
            raise CandidateError("SCOPE_EDIT_UNQUALIFIED") from None
        require(not any(row[2]=="absent" for row in effects),"SCOPE_REST_REMOVE_REQUIRES_RESTORE")
        dependencies=effect_dependencies(effects)
        require(observed_entities is None or dependencies<=set(observed_entities),"SCOPE_DEPENDENCY_UNVERIFIED")
        rows.append(row);all_effects.extend(effects)
        items.append({"source":op["source_id_sha256"],"adapter":binding.scope.lower(),
                      "original":binding.original_sha256,"candidate":digest(candidate.candidate_bytes),"dependencies":sorted(dependencies)})
    require(1<=len(all_effects)<=32 and len({row[0] for row in all_effects})==len(all_effects),"SCOPE_RUNTIME_NOT_UNIQUE")
    verify_runtime_sources(root,rows,all_effects,expected_graph=bundle.graph_sha256)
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
