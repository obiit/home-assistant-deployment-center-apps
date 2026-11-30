"""Scoped local review, not an automatic AI export or permission to write.

Never returns whole YAML, headers, REST URLs, secret values, arbitrary state
attributes, or integration storage. Template leaves and Pyscript source may
contain arbitrary text: known sensitive patterns cause the ENTIRE fragment to
be withheld. This is not exhaustive secret detection; Desktop must display the
exact projection and get explicit sharing consent before including it in ZIP.
"""
from __future__ import annotations
import re
import json
from pathlib import Path
from .source_graph_review import discover, MAX_FILE
from .file_candidate_review import SourceBinding, CandidateError, _read, _nodes, _allowed_node, availability_add_anchor, digest, STR, MASK
from yaml.nodes import ScalarNode

# Block, do not redact into potentially executable replacement values.
SENSITIVE=re.compile(r"(?i)(://|(?<![A-Za-z0-9])(?:bearer|authorization|password|passwd|secret|token|access[_-]?token|api[_-]?key|private[_-]?key|credential|webhook|client[_-]?secret)(?![A-Za-z0-9])|\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b|(?<![A-Za-z0-9_])[A-Za-z0-9+/=_-]{40,}(?![A-Za-z0-9_]))")
MAX_CONTENT=256*1024
MAX_FRAGMENT=48*1024
MAX_FRAGMENTS=128
SCOPES={'ROOT','REST','TEMPLATE','SENSOR','PYSCRIPT_CANDIDATE','PYSCRIPT','HOMEASSISTANT','PACKAGES','OTHER'}


def graph_sha256(graph):
    return digest(json.dumps(graph,ensure_ascii=True,sort_keys=True,separators=(',',':')).encode('ascii'))


def sensitive(text):
    return bool(MASK.search(text) or SENSITIVE.search(text) or any(ord(c)<32 and c not in '\t\n\r' for c in text))


def collect(root:Path, *, include_content:bool=False):
    first=discover(root)
    sources=[]; gaps=[]; total=0; fragment_count=0; yaml_rows=[]
    for file in first['files']:
        candidate_scopes=set(file['scopes']) & SCOPES
        if not candidate_scopes: continue
        if len(candidate_scopes)!=1 or set(file['scopes'])!=candidate_scopes:
            gaps.append({'code':'AMBIGUOUS_SCOPE','source_sha256':file['sha256']}); continue
        scope=next(iter(candidate_scopes))
        try:
            binding=SourceBinding(file['path'],file['sha256'],scope)
            data=_read(root,binding)
        except CandidateError:
            gaps.append({'code':'SOURCE_BINDING_UNAVAILABLE','source_sha256':file['sha256']}); continue
        row={'source_id_sha256':digest((scope+'\n'+file['path']).encode()),'relative_path':file['path'],
             'scope':scope,'original_sha256':file['sha256'],'size_bytes':file['size_bytes'],
             'syntax':file['syntax'],'fragments':[]}
        def fragment(path,value,kind,*,absent=False,metadata_only=False):
            nonlocal total,fragment_count
            if fragment_count>=MAX_FRAGMENTS:
                return False
            fragment_count+=1
            byte_value=value.encode('utf-8')
            meta={'kind':kind,'node_path':list(path),'original_fragment_sha256':digest(byte_value),'bytes':len(byte_value)}
            if absent:
                meta['status']='ABSENT_ADD_CANDIDATE'
            elif metadata_only:
                meta['status']='LOCAL_NODE_HASH_ONLY'
            elif not include_content:
                meta['status']='CONTENT_NOT_REQUESTED'
            elif len(byte_value)>MAX_FRAGMENT or total+len(byte_value)>MAX_CONTENT:
                meta['status']='CONTENT_LIMIT'
            elif sensitive(value):
                meta['status']='SENSITIVE_FRAGMENT_WITHHELD'
            else:
                meta['status']='LOCAL_PREVIEW_REQUIRES_EXPLICIT_SHARE_CONSENT'
                meta['content']=value; total+=len(byte_value)
            row['fragments'].append(meta)
            return True
        try:
            text=data.decode('utf-8')
            if scope=='PYSCRIPT_CANDIDATE':
                # Syntax errors are deliberately still reviewable. No import or
                # execution. Raw file only as a LOCAL preview with opt-in.
                if not fragment((),text,'PYSCRIPT_SOURCE'):
                    gaps.append({'code':'FRAGMENT_LIMIT','source_sha256':file['sha256']})
            else:
                nodes=_nodes(text)
                for path,node in nodes.items():
                    if isinstance(node,ScalarNode) and node.tag==STR and _allowed_node(scope,path,nodes):
                        if not fragment(path,node.value,'YAML_TEMPLATE_SCALAR'):
                            gaps.append({'code':'FRAGMENT_LIMIT','source_sha256':file['sha256']}); break
                        if path[-1] == 'state':
                            availability_path=path[:-1]+('availability',)
                            if availability_add_anchor(scope,availability_path,nodes) is not None:
                                if not fragment(availability_path,'','YAML_TEMPLATE_AVAILABILITY_ABSENT',absent=True):
                                    gaps.append({'code':'FRAGMENT_LIMIT','source_sha256':file['sha256']}); break
                yaml_rows.append((row,binding))
        except (CandidateError,UnicodeError,RecursionError):
            gaps.append({'code':'SOURCE_STRUCTURE_UNSUPPORTED','source_sha256':file['sha256']})
        sources.append(row)
    # Prioritize the existing, explicitly shareable fragments. Generic node
    # metadata may not crowd them out or expand raw content disclosure.
    from .yaml_node_review import metadata_nodes
    for row,binding in yaml_rows:
        available=max(0,MAX_FRAGMENTS-fragment_count)
        try:
            text=_read(root,binding).decode('utf-8');nodes=_nodes(text)
            for i,(path,raw) in enumerate(metadata_nodes(text,nodes,available+1)):
                if i>=available:
                    gaps.append({'code':'YAML_NODE_METADATA_LIMIT','source_sha256':binding.original_sha256}); break
                fragment(path,raw,'YAML_NODE',metadata_only=True)
        except (CandidateError,UnicodeError,RecursionError):
            gaps.append({'code':'YAML_NODE_METADATA_UNAVAILABLE','source_sha256':binding.original_sha256})
    # Convergence of the whole discovered graph, not just a second read of
    # the selected fragments. No claim of effective HA include ownership.
    if discover(root)!=first:
        raise CandidateError('SOURCE_GRAPH_CHANGED_DURING_CONTENT_REVIEW')
    return {'schema':'hadc.local-source-content-review.v1','status':'LOCAL_REVIEW_ONLY',
            'source_graph_sha256':graph_sha256(first),'sources':sources,'includes':first['includes'],'graph_issues':first['issues'],'gaps':gaps,
            'included_content_bytes':total,'content_requested':include_content,
            'same_graph_observed_twice':True,'effective_ha_source_ownership_verified':False,
            'automatic_secret_detection_complete':False,'ai_export_authorized':False,'write_authorized':False}
