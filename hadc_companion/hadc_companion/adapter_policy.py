"""File admission for scoped, declarative revisions. The web service can only review.
Policy is local input; package fields cannot declare their own write scope."""
from __future__ import annotations

import re
from pathlib import PurePosixPath

from .file_bundle_review import canonical, hash_ok, prepare, require
from .file_candidate_review import digest
from .source_content_review import graph_sha256
from .source_graph_review import discover

NUMBER = r"-?(?:0|[1-9][0-9]{0,5})(?:\.[0-9]{1,6})?"
ENTITY = r"(?:sensor|binary_sensor|input_number|input_boolean)\.[a-z0-9_]{1,80}"
# This grammar has no function supplied by the package, attribute lookup, network or filesystem.
VALUE = re.compile(r"\{\{\s*(?:" + NUMBER + r"|states\('(" + ENTITY +
                   r")'\)\s*\|\s*float\(0\)(?:\s*[+*-]\s*" + NUMBER + r")?)\s*\}\}\Z", re.ASCII)

def scope_digest(target, identities):
    require(hash_ok(target) and 1 <= len(identities) <= 8 and all(hash_ok(v) for v in identities)
            and len(set(identities))==len(identities), "SCOPE_LOCAL_IDENTITIES_INVALID")
    return digest(canonical({"target":target,"sources":sorted(identities),"policy":"template-scalar.v1"}))

def assess(root, proposal, target, approved_ids=(), observed_entities=()):
    bundle=prepare(root,proposal,target)
    require(all(op["operation"]=="EDIT_TEMPLATE_SCALARS" for op in proposal["files"]),
            "SCOPE_EXECUTABLE_OR_ADAPTER_UNQUALIFIED")
    graph=discover(root)
    # An absent optional executable source directory cannot own an included YAML sensor.
    blocking = [row for row in graph["issues"] if not (
        row.get("code") == "PYSCRIPT_DIRECTORY_NOT_OBSERVED" and row.get("source") == "pyscript")]
    require(graph_sha256(graph)==bundle.graph_sha256 and not blocking, "SCOPE_GRAPH_INCOMPLETE")
    items=[]
    for op,candidate in zip(proposal["files"],bundle.candidates,strict=True):
        binding=candidate.binding
        require(op["operation"]=="EDIT_TEMPLATE_SCALARS" and binding.scope in {"TEMPLATE","REST"},
                "SCOPE_EXECUTABLE_OR_ADAPTER_UNQUALIFIED")
        path=PurePosixPath(binding.relative_path)
        edges=[edge for edge in graph["includes"] if edge["to"]==str(path)]
        require(len(edges)==1 and edges[0]["from"]=="configuration.yaml" and edges[0]["tag"]=="!include"
                and edges[0]["scope_candidate"]==binding.scope, "SCOPE_INCLUDE_OWNER_UNPROVEN")
        dependencies=set()
        for edit in op["edits"]:
            require(edit["operation"]=="REPLACE_SCALAR","SCOPE_EDIT_UNQUALIFIED")
            match=VALUE.fullmatch(edit["new_template"].strip())
            require(match is not None,"SCOPE_TEMPLATE_EXPRESSION_UNQUALIFIED")
            if match[1]:
                if observed_entities is not None:
                    require(match[1] in observed_entities,"SCOPE_DEPENDENCY_UNVERIFIED")
                dependencies.add(match[1])
        items.append({"source":op["source_id_sha256"],"adapter":binding.scope.lower(),
                      "original":binding.original_sha256,"candidate":digest(candidate.candidate_bytes),
                      "dependencies":sorted(dependencies)})
    require(discover(root)==graph,"SCOPE_GRAPH_CHANGED")
    return {"schema":"hadc.scoped-file-assessment.v1","target":target,"graph":bundle.graph_sha256,
            "proposal":bundle.proposal_sha256,"files":items,"write_authorized":False,
            "in_local_scope":all(x["source"] in approved_ids for x in items)}

def scoped_materializer(root, proposal, target, approved_ids, observed_entities):
    require(observed_entities is not None, "SCOPE_DEPENDENCY_UNVERIFIED")
    report=assess(root,proposal,target,approved_ids,observed_entities)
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
