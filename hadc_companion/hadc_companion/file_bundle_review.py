"""Strict source-bound multi-file AI proposal, local read-only preparation.

A proposal is untrusted. It identifies source IDs from the disclosed graph,
never supplies filesystem paths. No key enrollment, backup, write, activation,
automatic retry, or restoration is authorized. Candidate bytes are local only.
"""
from __future__ import annotations
import json
from dataclasses import dataclass, field
from pathlib import Path
from .file_candidate_review import (SourceBinding,TemplateEdit,AvailabilityAdd,Candidate,CandidateError,
    digest,HEX,MAX_EDITS,MAX_TEMPLATE,materialize_yaml,materialize_pyscript,CREATE_TEMPLATE_PATH,absent_hash,_read)
from .source_graph_review import discover
from .source_content_review import sensitive,graph_sha256,SCOPES

MAX_FILES=8
MAX_PROPOSAL_BYTES=512*1024
MAX_PYSCRIPT_BYTES=48*1024


def canonical(value):
    try:
        return json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(',',':'),allow_nan=False).encode('ascii')
    except (TypeError,ValueError,RecursionError):
        raise CandidateError('FILE_BUNDLE_INVALID_JSON') from None


def require(condition, code):
    if not condition: raise CandidateError(code)


def exact(value,keys): return type(value) is dict and set(value)==set(keys)
def hash_ok(value): return type(value) is str and HEX.fullmatch(value) is not None


def safe_text(text, maximum):
    require(type(text) is str,'FILE_BUNDLE_TEXT_INVALID')
    try: data=text.encode('utf-8')
    except UnicodeError: raise CandidateError('FILE_BUNDLE_TEXT_INVALID') from None
    require(0<len(data)<=maximum and not sensitive(text),'FILE_BUNDLE_SENSITIVE_OR_OVERSIZE_TEXT')
    return data


@dataclass(frozen=True)
class PreparedBundle:
    target_sha256: str
    graph_sha256: str
    proposal_sha256: str
    candidates: tuple[Candidate,...] = field(repr=False)

    def report(self):
        return {'schema':'hadc.file-bundle-review.v1','status':'READ_ONLY_CANDIDATES_MATERIALIZED',
                'target_sha256':self.target_sha256,'source_graph_sha256':self.graph_sha256,
                'proposal_sha256':self.proposal_sha256,'file_count':len(self.candidates),
                'files':[{'source_id_sha256':digest((c.binding.scope+'\n'+c.binding.relative_path).encode()),
                          **c.report()} for c in self.candidates],
                'effective_ha_source_ownership_verified':False,'ha_candidate_validated':False,
                'full_backup_verified':False,'dependency_order_verified':False,'atomic_transaction':False,
                'write_authorized':False,'rollback_authorized':False,'automatic_retry_authorized':False}


OPERATIONS = frozenset(("EDIT_TEMPLATE_SCALARS", "REPLACE_PYSCRIPT", "REPLACE_YAML_NODES", "CREATE_TEMPLATE_FILE"))


def validate_operations(proposal):
    """Reject every unknown operation before reading sources or preparing a candidate."""
    require(type(proposal) is dict and type(proposal.get("files")) is list
            and 1 <= len(proposal["files"]) <= MAX_FILES, "FILE_BUNDLE_COUNT_INVALID")
    require(all(type(row) is dict and type(row.get("operation")) is str
                and row["operation"] in OPERATIONS for row in proposal["files"]),
            "FILE_BUNDLE_OPERATION_DENIED")
    # A cohort may include both new and existing sources. Explicit presence
    # is bound per source in the signed scoped-v2 plan, not per package.


def prepare(root:Path,proposal:dict,expected_target:str)->PreparedBundle:
    require(exact(proposal,('schema','target_sha256','source_graph_sha256','files')) and
            proposal['schema']=='hadc.file-change-proposal.v1','FILE_BUNDLE_SCHEMA_INVALID')
    require(hash_ok(expected_target) and hash_ok(proposal['target_sha256']) and proposal['target_sha256']==expected_target,
            'FILE_BUNDLE_TARGET_MISMATCH')
    require(hash_ok(proposal['source_graph_sha256']),'FILE_BUNDLE_GRAPH_HASH_INVALID')
    require(type(proposal['files']) is list and 1<=len(proposal['files'])<=MAX_FILES,'FILE_BUNDLE_COUNT_INVALID')
    validate_operations(proposal)
    payload=canonical(proposal)
    require(len(payload)<=MAX_PROPOSAL_BYTES,'FILE_BUNDLE_SIZE_LIMIT')
    graph=discover(root); gh=graph_sha256(graph)
    require(gh==proposal['source_graph_sha256'],'FILE_BUNDLE_SOURCE_GRAPH_CHANGED')
    sources={}
    for file in graph['files']:
        scopes=set(file['scopes'])
        if len(scopes)!=1 or not scopes<=SCOPES: continue
        scope=next(iter(scopes)); ident=digest((scope+'\n'+file['path']).encode())
        require(ident not in sources,'FILE_BUNDLE_AMBIGUOUS_SOURCE_ID')
        sources[ident]=(file,scope)
    seen=set(); created_uids=set(); candidates=[]
    for operation in proposal['files']:
        require(type(operation) is dict and operation.get('operation') in OPERATIONS,
                'FILE_BUNDLE_OPERATION_DENIED')
        kind=operation['operation']
        if kind=='CREATE_TEMPLATE_FILE':
            require(exact(operation,('operation','source_id_sha256','original_sha256','relative_path','source_text')),
                    'FILE_BUNDLE_OPERATION_FIELDS_INVALID')
            path=operation['relative_path']; ident=operation['source_id_sha256']
            require(type(path) is str and CREATE_TEMPLATE_PATH.fullmatch(path) and hash_ok(ident) and
                    ident==digest(('TEMPLATE\n'+path).encode()) and ident not in sources and ident not in seen and
                    operation['original_sha256']==absent_hash(ident),'CREATE_SOURCE_BINDING_INVALID')
            binding=SourceBinding(path,operation['original_sha256'],'TEMPLATE',absent=True)
            require(_read(root,binding) is None,'CREATE_SOURCE_ALREADY_PRESENT')
            from .adapter_policy import create_template_effects,create_template_owner
            data=safe_text(operation['source_text'],MAX_PYSCRIPT_BYTES)
            create_template_owner(root,graph,path)
            effects=create_template_effects(data)
            uids={row[0] for row in effects}
            require(not (created_uids & uids),'SCOPE_RUNTIME_NOT_UNIQUE')
            created_uids.update(uids); seen.add(ident)
            require(len(created_uids)<=32,'SCOPE_RUNTIME_NOT_UNIQUE')
            candidates.append(Candidate(binding,data,len(effects),'EXPLICIT_ABSENCE_STATIC_TEMPLATE_CREATE'))
            continue
        require(exact(operation,('operation','source_id_sha256','original_sha256',
            {'EDIT_TEMPLATE_SCALARS':'edits','REPLACE_PYSCRIPT':'source_text','REPLACE_YAML_NODES':'edits'}[kind])),'FILE_BUNDLE_OPERATION_FIELDS_INVALID')
        ident=operation['source_id_sha256']; original=operation['original_sha256']
        require(hash_ok(ident) and hash_ok(original) and ident not in seen and ident in sources,'FILE_BUNDLE_SOURCE_UNKNOWN_OR_DUPLICATE')
        seen.add(ident); file,scope=sources[ident]
        require(original==file['sha256'],'FILE_BUNDLE_ORIGINAL_CHANGED')
        binding=SourceBinding(file['path'],original,scope)
        if kind=='REPLACE_PYSCRIPT':
            candidate=materialize_pyscript(root,binding,safe_text(operation['source_text'],MAX_PYSCRIPT_BYTES))
        elif kind=='REPLACE_YAML_NODES':
            from .yaml_node_review import materialize, path_ok, MAX_NODE_BYTES
            edits=operation['edits']
            require(type(edits) is list and 1<=len(edits)<=MAX_EDITS,'FILE_BUNDLE_EDITS_INVALID')
            for edit in edits:
                require(exact(edit,('operation','node_path','original_fragment_sha256','replacement_json')) and
                        edit['operation']=='REPLACE_NODE' and path_ok(edit['node_path']) and
                        hash_ok(edit['original_fragment_sha256']),'YAML_NODE_EDIT_INVALID')
                safe_text(edit['replacement_json'],MAX_NODE_BYTES)
            candidate=materialize(root,binding,edits)
        else:
            raw_edits=operation['edits']
            require(type(raw_edits) is list and 1<=len(raw_edits)<=MAX_EDITS,'FILE_BUNDLE_EDITS_INVALID')
            edits=[]
            for edit in raw_edits:
                require(type(edit) is dict and edit.get('operation') in ('REPLACE_SCALAR','ADD_AVAILABILITY'),'FILE_BUNDLE_EDIT_DENIED')
                replace=edit['operation']=='REPLACE_SCALAR'
                keys=('operation','node_path','new_template','old_scalar_sha256') if replace else ('operation','node_path','new_template')
                require(exact(edit,keys),'FILE_BUNDLE_EDIT_FIELDS_INVALID')
                path=edit['node_path']; new=edit['new_template']
                require(type(path) is list and 1<=len(path)<=5 and all(
                    (type(x) is int and 0<=x<50000) or (type(x) is str and x in {'template','rest','sensor','state','value_template','availability'}) for x in path),
                    'FILE_BUNDLE_NODE_PATH_INVALID')
                safe_text(new,MAX_TEMPLATE)
                if replace:
                    require(hash_ok(edit['old_scalar_sha256']),'FILE_BUNDLE_SCALAR_HASH_INVALID')
                    edits.append(TemplateEdit(tuple(path),edit['old_scalar_sha256'],new))
                else: edits.append(AvailabilityAdd(tuple(path),new))
            candidate=materialize_yaml(root,binding,tuple(edits))
        candidates.append(candidate)
    # Compare all observed source candidates, including include graph, again.
    require(discover(root)==graph,'FILE_BUNDLE_SOURCE_GRAPH_CHANGED')
    return PreparedBundle(expected_target,gh,digest(payload),tuple(candidates))
