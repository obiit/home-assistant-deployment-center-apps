"""General, source-bound YAML subtree replacement. No HA write or execution.

The proposed value is strict JSON (a portable subset of YAML). Existing source
bytes outside the reviewed node spans are preserved. No secret/include node is
replaced, introduced or evaluated. Runtime semantics are deliberately not inferred.
"""
from __future__ import annotations
import json
import math
import re
from .file_candidate_review import Candidate, CandidateError, _nodes, _shape, _read, digest
from .source_graph_review import MAX_FILE

KEY = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,80}\Z', re.ASCII)
POLICY = 'EXACT_YAML_NODE_DIFF_NOT_HA_VALIDATED'
MAX_NODE_BYTES = 32 * 1024
TAGS = {'tag:yaml.org,2002:' + name for name in ('map','seq','str','int','float','bool','null')}


def need(ok, code):
    if not ok:
        raise CandidateError(code)


def prefix(a, b):
    return b[:len(a)] == a


def path_ok(path):
    from .source_content_review import sensitive
    return type(path) is list and len(path) <= 8 and all(
        (type(x) is int and 0 <= x < 50000) or
        (type(x) is str and KEY.fullmatch(x) and not sensitive(x)) for x in path)


def raw_span(text, node):
    return text[node.start_mark.index:node.end_mark.index]


def node_protected(node):
    from .source_content_review import sensitive
    from yaml.nodes import ScalarNode,MappingNode
    return (node.tag not in TAGS or
            isinstance(node,ScalarNode) and sensitive(node.value) or
            isinstance(node,MappingNode) and any(sensitive(k.value) for k,_ in node.value))


def eligible(text, path, nodes):
    from .source_content_review import sensitive
    if not path_ok(list(path)) or path not in nodes:
        return False
    raw = raw_span(text, nodes[path])
    return (0 < len(raw.encode('utf-8')) <= MAX_NODE_BYTES and not sensitive(raw)
            and not any(node_protected(n) for p,n in nodes.items() if prefix(path,p)))


def metadata_nodes(text, nodes, limit):
    """Bounded safe node metadata, without copying content into the export."""
    from .source_content_review import sensitive
    protected=set()
    for path,node in nodes.items():
        if node_protected(node):
            protected.update(path[:i] for i in range(len(path)+1))
    count=0
    for path,node in nodes.items():
        if count >= limit: break
        if path in protected or not path_ok(list(path)): continue
        start,end=node.start_mark.index,node.end_mark.index
        if not 0 < end-start <= MAX_NODE_BYTES: continue
        raw=text[start:end]
        if len(raw.encode('utf-8'))>MAX_NODE_BYTES or sensitive(raw): continue
        yield path,raw
        count+=1


def render(value_text):
    from .source_content_review import sensitive
    import yaml
    def pairs(items):
        result = {}
        for k,v in items:
            need(k not in result, 'YAML_NODE_DUPLICATE_KEY')
            result[k] = v
        return result
    def validate(v, depth=0):
        need(depth <= 24, 'YAML_NODE_VALUE_DEPTH')
        if type(v) is dict:
            for k,child in v.items():
                need(path_ok([k]), 'YAML_NODE_KEY_DENIED')
                validate(child,depth+1)
        elif type(v) is list:
            for child in v: validate(child,depth+1)
        elif type(v) is str:
            need(not sensitive(v), 'YAML_NODE_VALUE_DENIED')
        elif type(v) is float:
            need(math.isfinite(v), 'YAML_NODE_NUMBER_INVALID')
        else:
            need(type(v) in (str,int,bool,type(None)), 'YAML_NODE_VALUE_INVALID')
    def equal(a,b):
        if type(a) is not type(b): return False
        if type(a) is dict: return a.keys()==b.keys() and all(equal(a[k],b[k]) for k in a)
        if type(a) is list: return len(a)==len(b) and all(equal(x,y) for x,y in zip(a,b))
        return a==b
    try:
        need(type(value_text) is str and 0 < len(value_text.encode('utf-8')) <= MAX_NODE_BYTES
             and not sensitive(value_text), 'YAML_NODE_VALUE_DENIED')
        # Reject non-JSON constants rather than treating them as null.
        def invalid_constant(_): raise CandidateError('YAML_NODE_NUMBER_INVALID')
        value=json.loads(value_text,object_pairs_hook=pairs,parse_constant=invalid_constant)
        validate(value)
        flow=json.dumps(value,ensure_ascii=False,separators=(',',':'),allow_nan=False)
        need(not sensitive(flow) and len(flow.encode('utf-8'))<=MAX_NODE_BYTES,'YAML_NODE_VALUE_DENIED')
        rendered=_nodes(flow)
        need(all(n.tag in TAGS for n in rendered.values()) and equal(value,yaml.safe_load(flow)),
             'YAML_NODE_VALUE_ROUNDTRIP_FAILED')
        return flow, rendered
    except (UnicodeError, ValueError, TypeError, RecursionError, yaml.YAMLError):
        raise CandidateError('YAML_NODE_VALUE_INVALID') from None


def materialize(root,binding,edits):
    need(binding.scope != 'PYSCRIPT_CANDIDATE','YAML_NODE_SCOPE_DENIED')
    original=_read(root,binding)
    try: text=original.decode('utf-8')
    except UnicodeError: raise CandidateError('SOURCE_ENCODING_UNSUPPORTED') from None
    nodes=_nodes(text)
    selected={}; replacements=[]
    for edit in edits:
        path=tuple(edit['node_path'])
        need(path_ok(edit['node_path']) and eligible(text,path,nodes),'YAML_NODE_ORIGINAL_DENIED')
        need(not any(prefix(p,path) or prefix(path,p) for p in selected),'YAML_NODE_OVERLAP')
        node=nodes[path]; old=raw_span(text,node)
        need(digest(old.encode('utf-8'))==edit['original_fragment_sha256'],'YAML_NODE_HASH_CHANGED')
        flow,new=render(edit['replacement_json'])
        old_projection={p[len(path):]:_shape(n) for p,n in nodes.items() if prefix(path,p)}
        new_projection={p:_shape(n) for p,n in new.items()}
        need(old_projection!=new_projection,'YAML_NODE_NO_CHANGE')
        selected[path]=new_projection
        # Block collection marks can include the indentation before a following
        # key. Preserve the final newline/indent; structural equality below
        # rejects any parse ambiguity. Flow values are a single syntactic node.
        tail=re.search(r'(?:\r?\n[ \t]*)+\Z',old)
        # YAML permits indentationless block sequences as mapping values. A
        # flow collection at the same column is not valid in that position.
        # Indent inside the replaced span, without modifying surrounding bytes.
        pad=0
        if path and type(path[-1]) is str:
            from yaml.nodes import MappingNode
            parent=nodes[path[:-1]]
            if isinstance(parent,MappingNode):
                key=next(k for k,_ in parent.value if k.value==path[-1])
                if node.start_mark.line>key.start_mark.line and node.start_mark.column<=key.start_mark.column:
                    pad=key.start_mark.column+2-node.start_mark.column
        replacements.append((node.start_mark.index,node.end_mark.index,' '*pad+flow+(tail.group(0) if tail else '')))
    expected={p:_shape(n) for p,n in nodes.items() if not any(prefix(q,p) for q in selected)}
    for path,children in selected.items():
        expected.update({path+p:shape for p,shape in children.items()})
    candidate=text;last=len(text)
    for start,end,value in sorted(replacements,reverse=True):
        need(0<=start<=end<=last,'YAML_NODE_OVERLAP')
        candidate=candidate[:start]+value+candidate[end:];last=start
    data=candidate.encode('utf-8')
    need(len(data)<=MAX_FILE and data!=original,'YAML_NODE_CANDIDATE_LIMIT')
    need({p:_shape(n) for p,n in _nodes(candidate).items()}==expected,'YAML_NODE_UNEXPECTED_SEMANTIC_DIFF')
    need(_read(root,binding)==original,'SOURCE_HASH_CHANGED')
    policy=POLICY
    if binding.scope=="REST" and len(edits)==1:
        from .adapter_policy import rest_append_effects,rest_append_request_policy
        try:
            append=rest_append_effects(original,data)
            if append is not None and append[1][0][1]=="absent" and tuple(edits[0]["node_path"])==append[0]:
                policy=rest_append_request_policy(nodes,(append[0][0],))
        except CandidateError:
            pass # Still a generic candidate; the scoped adapter independently refuses it.
    return Candidate(binding,data,len(edits),policy)
