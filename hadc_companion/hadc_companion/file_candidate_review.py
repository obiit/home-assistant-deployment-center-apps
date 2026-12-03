"""Local, non-authorizing candidate materialization for the file-based pilot.

No write endpoint, HA reload, execution, or raw export. The source binding is
an input from a future *local* ownership review, not proof of effective HA
ownership, authenticated target identity, approval, or capability. All candidate
bytes stay local. The policy deliberately rejects ambiguous YAML structures.
"""
from __future__ import annotations

import ast
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
import os

import yaml
from yaml.events import AliasEvent
from yaml.nodes import MappingNode, ScalarNode, SequenceNode

from .source_graph_review import DIR_FLAGS, MAX_FILE, MAX_DEPTH, MAX_NODES, components, read_file, ScopeError

STR = 'tag:yaml.org,2002:str'
KNOWN_TAGS = {'tag:yaml.org,2002:' + k for k in ('map','seq','str','int','float','bool','null','timestamp','binary')}
KNOWN_TAGS |= {'!secret','!include','!include_dir_list','!include_dir_named','!include_dir_merge_list','!include_dir_merge_named'}
HEX = re.compile(r'[0-9a-f]{64}\Z')
MASK = re.compile(r'(?i)(__hadc_redacted_secret__|\[redacted\]|<redacted>|__redacted__|\*\*\*redacted\*\*\*|\[masked\]|<masked>)')
MAX_EDITS = 32
MAX_TEMPLATE = 32 * 1024


class CandidateError(Exception):
    """Stable error code only; no raw source or parser exception."""


def reject(code):
    raise CandidateError(code)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# A signed absence identity is NOT the hash of empty file bytes. Every
# caller must also bind the explicit presence state to its operation.
CREATE_TEMPLATE_PATH = re.compile(r"hadc-managed/[a-z][a-z0-9_-]{0,63}\.yaml\Z",re.ASCII)
ABSENCE_DOMAIN = b"HADC-FILE-ABSENT-v1\n"


def absent_hash(source_id):
    if not HEX.fullmatch(source_id):reject('SOURCE_PATH_DENIED')
    return digest(ABSENCE_DOMAIN+source_id.encode('ascii'))


def image_hash(source_id, data):
    return absent_hash(source_id) if data is None else digest(data)


def assert_absent(parent, name):
    try:
        os.stat(name,dir_fd=parent,follow_symlinks=False)
    except FileNotFoundError:
        return
    reject('CREATE_SOURCE_ALREADY_PRESENT')


@dataclass(frozen=True)
class SourceBinding:
    relative_path: str
    original_sha256: str
    scope: str
    absent: bool = False

    def __post_init__(self):
        try:
            components(self.relative_path)
        except ScopeError:
            reject('SOURCE_PATH_DENIED')
        if not HEX.fullmatch(self.original_sha256):
            reject('INVALID_ORIGINAL_HASH')
        if self.scope not in {'ROOT', 'REST', 'TEMPLATE', 'SENSOR', 'PYSCRIPT_CANDIDATE', 'PYSCRIPT', 'HOMEASSISTANT', 'PACKAGES', 'OTHER'}:
            reject('SOURCE_SCOPE_DENIED')
        if self.absent and (self.scope != 'TEMPLATE' or not CREATE_TEMPLATE_PATH.fullmatch(self.relative_path) or
                self.original_sha256 != absent_hash(digest((self.scope+'\n'+self.relative_path).encode()))):
            reject('CREATE_SOURCE_BINDING_INVALID')
        if self.scope == 'PYSCRIPT_CANDIDATE':
            if not self.relative_path.startswith('pyscript/') or not self.relative_path.endswith('.py'):
                reject('PYSCRIPT_SCOPE_MISMATCH')
        elif not self.relative_path.endswith(('.yaml','.yml')):
            reject('YAML_SCOPE_MISMATCH')
        if self.scope == 'ROOT' and self.relative_path != 'configuration.yaml':
            reject('ROOT_SCOPE_MISMATCH')


@dataclass(frozen=True)
class TemplateEdit:
    node_path: tuple[str | int, ...]
    old_scalar_sha256: str
    new_template: str = field(repr=False)


@dataclass(frozen=True)
class AvailabilityAdd:
    # Full original file hash is bound by SourceBinding; no fake old scalar.
    node_path: tuple[str | int, ...]
    new_template: str = field(repr=False)


@dataclass(frozen=True)
class Candidate:
    binding: SourceBinding = field(repr=False)
    candidate_bytes: bytes = field(repr=False)
    changed_count: int
    policy_status: str

    def report(self):
        return {
            'schema': 'hadc.local-file-candidate-review.v1',
            'status': 'CANDIDATE_MATERIALIZED_LOCAL_ONLY',
            'original_sha256': self.binding.original_sha256,
            'candidate_sha256': digest(self.candidate_bytes),
            'scope': self.binding.scope,
            'changed_count': self.changed_count,
            'policy_status': self.policy_status,
            'effective_ha_source_ownership_verified': False,
            'target_identity_verified': False,
            'ha_candidate_validated': False,
            'write_authorized': False,
            'raw_source_exported': False,
        }


def _read(root: Path, binding: SourceBinding) -> bytes | None:
    if binding.absent:
        from .source_graph_review import open_dir
        try:
            fd=os.open(root,DIR_FLAGS)
            try:
                parts=components(binding.relative_path)
                parent=open_dir(fd,"/".join(parts[:-1]))
                try:assert_absent(parent,parts[-1])
                finally:os.close(parent)
            finally:os.close(fd)
        except (OSError,ScopeError):reject('CREATE_PARENT_UNPROVEN')
        return None
    try:
        fd = os.open(root, DIR_FLAGS)
        try:
            data = read_file(fd, binding.relative_path)
        finally:
            os.close(fd)
    except (OSError, ScopeError):
        reject('SOURCE_READ_BLOCKED')
    if digest(data) != binding.original_sha256:
        reject('SOURCE_HASH_CHANGED')
    return data


def _decode(data):
    # UTF-8 BOM is preserved by leaving it in the text. PyYAML node marks use
    # character offsets, not byte offsets; re-encode only after editing.
    try:
        return data.decode('utf-8')
    except UnicodeError:
        reject('SOURCE_ENCODING_UNSUPPORTED')


def _nodes(text):
    """Return path -> node, reject alias/anchor, merge, duplicates and unknown tags."""
    try:
        events = yaml.parse(text, Loader=yaml.SafeLoader)
        count = 0
        for ev in events:
            count += 1
            if count > MAX_NODES * 3:
                reject('YAML_EVENT_LIMIT')
            if isinstance(ev, AliasEvent) or getattr(ev, 'anchor', None) is not None:
                reject('YAML_ALIAS_OR_ANCHOR_UNSUPPORTED')
        root = yaml.compose(text, Loader=yaml.SafeLoader)
    except (yaml.YAMLError, RecursionError, ValueError):
        reject('YAML_PARSE_FAILED')
    out = {}

    def walk(node, path):
        if node is None or len(path) > MAX_DEPTH or len(out) >= MAX_NODES:
            reject('YAML_NODE_LIMIT_OR_EMPTY')
        if node.tag not in KNOWN_TAGS:
            reject('YAML_UNKNOWN_TAG')
        out[path] = node
        if isinstance(node, MappingNode):
            if node.tag != 'tag:yaml.org,2002:map':
                reject('YAML_UNSUPPORTED_MAPPING_TAG')
            keys = set()
            for key, value in node.value:
                if not isinstance(key, ScalarNode) or key.tag != STR or key.value == '<<' or key.value in keys:
                    reject('YAML_AMBIGUOUS_MAPPING')
                keys.add(key.value)
                walk(value, path + (key.value,))
        elif isinstance(node, SequenceNode):
            if node.tag != 'tag:yaml.org,2002:seq':
                reject('YAML_UNSUPPORTED_SEQUENCE_TAG')
            for index, value in enumerate(node.value):
                walk(value, path + (index,))
        elif not isinstance(node, ScalarNode):
            reject('YAML_NODE_UNSUPPORTED')

    walk(root, ())
    return out


def _shape(node):
    if isinstance(node, ScalarNode):
        return ('scalar', node.tag, node.value)
    if isinstance(node, SequenceNode):
        return ('sequence', node.tag, len(node.value))
    return ('mapping', node.tag, tuple(k.value for k, _ in node.value))


def _allowed_node(scope, path, nodes):
    """Only template scalar leaves of known sensor-definition shapes.

    No root packages or source ownership inference: includes must be resolved
    separately. REST credentials, URL, includes, IDs, and polling unchanged.
    """
    if scope == 'ROOT':
        if not path or path[0] not in ('template','rest','sensor'):
            return False
        scope = path[0].upper()
        prefix = (path[0],)
    else:
        prefix = ()
    p = path[len(prefix):]
    # Modern template: list of blocks containing sensor: list of definitions.
    if scope == 'TEMPLATE':
        return (len(p) == 4 and type(p[0]) is int and p[1] == 'sensor' and
                type(p[2]) is int and p[3] in ('state','availability'))
    if scope == 'REST':
        return (len(p) == 4 and type(p[0]) is int and p[1] == 'sensor' and
                type(p[2]) is int and p[3] in ('value_template','availability'))
    if scope == 'SENSOR':
        platform = nodes.get(prefix + p[:1] + ('platform',))
        return (len(p) == 2 and type(p[0]) is int and isinstance(platform, ScalarNode) and
                platform.tag == STR and platform.value == 'rest' and p[1] in ('value_template','availability'))
    return False


def availability_add_anchor(scope, path, nodes):
    """Only absent availability in an unambiguous modern block template sensor.

    Insert before the existing state key, never reserialize the YAML document.
    Flow mappings, trigger-based unsupported shapes and non-string states fail closed.
    """
    if scope not in ('ROOT', 'TEMPLATE', 'REST', 'SENSOR') or not path or path[-1] != 'availability' or path in nodes:
        return None
    if scope == 'ROOT' and path[0] not in ('template','rest','sensor'):
        return None
    if not _allowed_node(scope, path, nodes):
        return None
    effective_scope = path[0].upper() if scope == 'ROOT' else scope
    if effective_scope != 'TEMPLATE':
        return None
    key = 'state' if effective_scope == 'TEMPLATE' else 'value_template'
    parent = nodes.get(path[:-1]); state_path = path[:-1] + (key,)
    state = nodes.get(state_path)
    if not isinstance(parent, MappingNode) or parent.flow_style or not isinstance(state, ScalarNode) or state.tag != STR:
        return None
    # Do not introduce support for triggered templates in this narrow adapter.
    block_path = path[:-3]
    block = nodes.get(block_path)
    if effective_scope == 'TEMPLATE' and (not isinstance(block, MappingNode) or any(k.value in ('trigger','triggers','action','actions') for k,_ in block.value)):
        return None
    return next((k for k,v in parent.value if k.value == key), None)


def _validate_template(value):
    if (not isinstance(value, str) or not value.strip() or len(value.encode('utf-8')) > MAX_TEMPLATE or
            '\x00' in value or MASK.search(value)):
        reject('INVALID_OR_REDACTED_TEMPLATE')
    # The exact Jinja candidate still needs HA-aware syntax, semantics and
    # user review. Do not interpret or execute it in this module.


def materialize_yaml(root: Path, binding: SourceBinding, edits: tuple[TemplateEdit | AvailabilityAdd, ...]) -> Candidate:
    if binding.scope == 'PYSCRIPT_CANDIDATE' or not 1 <= len(edits) <= MAX_EDITS:
        reject('YAML_EDIT_COUNT_OR_SCOPE')
    original = _read(root, binding)
    text = _decode(original)
    old_nodes = _nodes(text)
    replacements = []
    requested = {}
    added = set()
    for edit in edits:
        path = edit.node_path
        if (not isinstance(path, tuple) or not path or any(type(p) not in (int,str) for p in path) or
                path in requested or not _allowed_node(binding.scope, path, old_nodes)):
            reject('YAML_EDIT_PATH_DENIED')
        if isinstance(edit, AvailabilityAdd):
            anchor = availability_add_anchor(binding.scope, path, old_nodes)
            if anchor is None:
                reject('YAML_AVAILABILITY_ADD_DENIED')
            _validate_template(edit.new_template)
            start = anchor.start_mark.index
            # A simple literal state key, not a multiline/quoted key or explicit ? mapping.
            if text[start:anchor.end_mark.index] != anchor.value:
                reject('YAML_AVAILABILITY_ADD_DENIED')
            line_start = text.rfind('\n', 0, start) + 1
            prefix = text[line_start:start]
            if not re.fullmatch(r' *(?:- +)?', prefix) or len(prefix) != anchor.start_mark.column:
                reject('YAML_AVAILABILITY_ADD_DENIED')
            newline = '\r\n' if '\r\n' in text else '\n'
            if '\r' in text.replace('\r\n','') or (newline == '\r\n' and '\n' in text.replace('\r\n','')):
                reject('YAML_MIXED_NEWLINES_UNSUPPORTED')
            replacement = 'availability: ' + json.dumps(edit.new_template, ensure_ascii=False) + newline + ' ' * anchor.start_mark.column
            replacements.append((start,start,replacement))
            requested[path] = edit.new_template
            added.add(path)
            continue
        if not isinstance(edit, TemplateEdit):
            reject('YAML_EDIT_TYPE_DENIED')
        node = old_nodes.get(path)
        if not isinstance(node, ScalarNode) or node.tag != STR:
            reject('YAML_EDIT_NOT_STRING_SCALAR')
        if not HEX.fullmatch(edit.old_scalar_sha256) or digest(node.value.encode('utf-8')) != edit.old_scalar_sha256:
            reject('YAML_SCALAR_HASH_CHANGED')
        _validate_template(edit.new_template)
        if node.value == edit.new_template:
            reject('YAML_EDIT_NO_CHANGE')
        start, end = node.start_mark.index, node.end_mark.index
        # Block scalar spans may include the terminating line break; preserve
        # that whitespace so the next key remains at its original indentation.
        fragment = text[start:end]
        tail = re.search(r'(?:\r?\n[ \t]*)+\Z', fragment)
        suffix = tail.group(0) if tail and node.style in ('|','>') else ''
        replacement = json.dumps(edit.new_template, ensure_ascii=False) + suffix
        replacements.append((start,end,replacement))
        requested[path] = edit.new_template
    candidate = text
    last = len(text)
    for start,end,replacement in sorted(replacements, reverse=True):
        if not 0 <= start <= end <= last:
            reject('YAML_EDIT_OVERLAP')
        candidate = candidate[:start] + replacement + candidate[end:]
        last = start
    data = candidate.encode('utf-8')
    if len(data) > MAX_FILE:
        reject('CANDIDATE_SIZE_LIMIT')
    new_nodes = _nodes(candidate)
    if set(old_nodes) | added != set(new_nodes):
        reject('YAML_STRUCTURE_CHANGED')
    for path, node in old_nodes.items():
        expected = ('scalar', STR, requested[path]) if path in requested else _shape(node)
        if path + ('availability',) in added:
            keys = list(expected[2]); keys.insert(keys.index('state' if 'state' in keys else 'value_template'),'availability')
            expected = ('mapping', node.tag, tuple(keys))
        if _shape(new_nodes[path]) != expected:
            reject('YAML_UNEXPECTED_SEMANTIC_DIFF')
    for path in added:
        if _shape(new_nodes[path]) != ('scalar',STR,requested[path]):
            reject('YAML_UNEXPECTED_SEMANTIC_DIFF')
    # Detect drift during materialization; not an exclusive write lock.
    if _read(root, binding) != original:
        reject('SOURCE_HASH_CHANGED')
    return Candidate(binding, data, len(edits), 'EXACT_SCALAR_AND_AVAILABILITY_DIFF_NOT_HA_VALIDATED' if added else 'EXACT_SCALAR_DIFF_NOT_HA_VALIDATED')


# Static rejection layer only; deliberately not represented as a sandbox.
# Actual Pyscript evaluator semantics, services, runtime and code review remain
# separate release gates. No Python code is imported, compiled or executed.
_ALLOWED_IMPORTS = {'datetime', 'math', 'html'}
_DENIED_NAMES = {'eval','exec','compile','open','__import__','getattr','setattr','delattr',
                 'globals','locals','vars','dir','input','breakpoint','help','memoryview','type','object',
                 'os','sys','subprocess','socket','requests','urllib','pathlib','hass','builtins','importlib'}


def materialize_pyscript(root: Path, binding: SourceBinding, candidate: bytes) -> Candidate:
    if binding.scope != 'PYSCRIPT_CANDIDATE':
        reject('PYSCRIPT_SCOPE_MISMATCH')
    original = _read(root, binding)
    if not isinstance(candidate, bytes) or not candidate or len(candidate) > MAX_FILE:
        reject('CANDIDATE_SIZE_LIMIT')
    if original == candidate:
        reject('PYSCRIPT_NO_CHANGE')
    text = _decode(candidate)
    if '\x00' in text or MASK.search(text):
        reject('PYSCRIPT_REDACTION_OR_NUL')
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        reject('PYSCRIPT_SYNTAX_FAILED')
    for index, node in enumerate(ast.walk(tree)):
        if index >= MAX_NODES:
            reject('PYSCRIPT_AST_LIMIT')
        if isinstance(node, ast.Import):
            if any(alias.name not in _ALLOWED_IMPORTS or (alias.asname or alias.name) in _DENIED_NAMES for alias in node.names):
                reject('PYSCRIPT_IMPORT_DENIED')
        if isinstance(node, ast.ImportFrom):
            if node.level or node.module not in _ALLOWED_IMPORTS or any(alias.name == '*' or alias.name.startswith('_') or
                    (alias.asname or alias.name) in _DENIED_NAMES for alias in node.names):
                reject('PYSCRIPT_IMPORT_DENIED')
        if isinstance(node, ast.Name) and (node.id in _DENIED_NAMES or node.id.startswith('__')):
            reject('PYSCRIPT_NAME_DENIED')
        if isinstance(node, ast.Attribute) and node.attr.startswith('_'):
            reject('PYSCRIPT_PRIVATE_ATTRIBUTE_DENIED')
        if isinstance(node, (ast.Global, ast.Nonlocal, ast.ClassDef, ast.With, ast.AsyncWith)):
            reject('PYSCRIPT_CONSTRUCT_DENIED')
    if _read(root, binding) != original:
        reject('SOURCE_HASH_CHANGED')
    return Candidate(binding, candidate, 1, 'STATIC_SCREEN_ONLY_REQUIRES_CODE_AND_RUNTIME_REVIEW')
