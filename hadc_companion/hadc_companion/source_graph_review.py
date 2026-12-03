"""Experimental read-only source graph. Not a writer or HA load proof.

Uses YAML representation nodes (no constructors) and AST parsing (no execution).
Never returns source bytes, scalar values, secrets, or raw exception messages.
Path metadata is local-only via opt-in authenticated review, not AI export.
"""
from __future__ import annotations

import ast
import hashlib
import os
import re
import stat
from pathlib import Path, PurePosixPath

import yaml
from yaml.nodes import MappingNode, ScalarNode, SequenceNode

MAX_FILE = 512 * 1024
MAX_FILES = 256
MAX_TOTAL = 8 * 1024 * 1024
MAX_NODES = 50_000
MAX_DEPTH = 32
MAX_DIR_ENTRIES = 4096
COMPONENT = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_. -]{0,127}\Z")
DENIED = {".storage", ".git", "secrets.yaml", "secrets.yml", "custom_components",
          "www", "backups", "deps", "media", "node_modules", "tts"}
INCLUDES = {"!include", "!include_dir_list", "!include_dir_named",
            "!include_dir_merge_list", "!include_dir_merge_named"}
DOMAINS = {"rest", "template", "sensor", "pyscript", "homeassistant"}
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


class ScopeError(Exception):
    pass


def components(relative: str) -> tuple[str, ...]:
    # PurePosixPath normalizes "." and "//"; reject ambiguous raw forms first.
    pieces = relative.split("/")
    if (not relative or len(relative) > 512 or len(pieces) > MAX_DEPTH or
        any(not COMPONENT.fullmatch(x) or x.lower() in DENIED or x.startswith(".")
            for x in pieces)):
        raise ScopeError("PATH_POLICY_DENIED")
    return tuple(pieces)


def open_dir(root_fd: int, relative: str) -> int:
    current = os.dup(root_fd)
    try:
        for part in components(relative) if relative else ():
            next_fd = os.open(part, DIR_FLAGS, dir_fd=current)
            os.close(current)
            current = next_fd
        return current
    except BaseException:
        os.close(current)
        raise


def read_file(root_fd: int, relative: str) -> bytes:
    parts = components(relative)
    if not relative.lower().endswith((".yaml", ".yml", ".py")):
        raise ScopeError("FILE_TYPE_DENIED")
    parent = open_dir(root_fd, "/".join(parts[:-1]))
    fd = None
    try:
        fd = os.open(parts[-1], FILE_FLAGS, dir_fd=parent)
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or
            before.st_size > MAX_FILE):
            raise ScopeError("UNSAFE_FILE_OR_SIZE")
        data = bytearray()
        while len(data) <= MAX_FILE:
            chunk = os.read(fd, min(64 * 1024, MAX_FILE + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        after = os.fstat(fd)
        entry = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
        def identity(s):
            return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_nlink)
        if len(data) > MAX_FILE or len(data) != before.st_size or not (
                identity(before) == identity(after) == identity(entry)):
            raise ScopeError("SOURCE_CHANGED_DURING_READ")
        return bytes(data)
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent)


def discover(root: Path) -> dict:
    files: dict[str, dict] = {}
    edges: list[dict] = []
    issues: list[dict] = []
    cache: dict[str, bytes] = {}
    visited: set[tuple[str, str]] = set()
    node_count = dir_entries = total = 0

    def issue(code: str, path: str, line: int | None = None):
        if len(issues) < 1024:
            issues.append({"code": code, "source": path, "line": line})
        elif issues[-1]["code"] != "ISSUE_LIMIT":
            issues.append({"code": "ISSUE_LIMIT", "source": "configuration.yaml", "line": None})

    def load(path: str, scope: str) -> bytes | None:
        nonlocal total
        try:
            if path not in cache:
                if len(cache) >= MAX_FILES:
                    raise ScopeError("FILE_LIMIT")
                data = read_file(root_fd, path)
                if total + len(data) > MAX_TOTAL:
                    raise ScopeError("TOTAL_BYTE_LIMIT")
                total += len(data)
                cache[path] = data
                files[path] = {"path": path, "sha256": hashlib.sha256(data).hexdigest(),
                               "size_bytes": len(data), "scopes": [], "syntax": "NOT_CHECKED"}
            if scope not in files[path]["scopes"]:
                files[path]["scopes"].append(scope)
            return cache[path]
        except (OSError, ScopeError) as exc:
            issue(str(exc) if isinstance(exc, ScopeError) else "SOURCE_INACCESSIBLE", path)
            return None

    def list_candidates(directory: str, suffix: str):
        nonlocal dir_entries
        try:
            fd = open_dir(root_fd, directory)
            try:
                # scandir bounds enumeration before sorting, unlike listdir.
                with os.scandir(fd) as entries:
                    names = []
                    for entry in entries:
                        dir_entries += 1
                        if dir_entries > MAX_DIR_ENTRIES:
                            raise ScopeError("DIRECTORY_ENTRY_LIMIT")
                        names.append(entry.name)
                result = []
                for name in sorted(names):
                    if name.startswith(".") or name.lower() in DENIED:
                        continue
                    child = f"{directory}/{name}" if directory else name
                    try:
                        components(child)
                        meta = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    except (OSError, ScopeError):
                        issue("DIRECTORY_MEMBER_UNVERIFIED", directory)
                        continue
                    if stat.S_ISLNK(meta.st_mode):
                        issue("SYMLINK_BLOCKED", child)
                    elif stat.S_ISDIR(meta.st_mode):
                        result.extend(list_candidates(child, suffix))
                    elif stat.S_ISREG(meta.st_mode) and name.lower().endswith(suffix):
                        result.append(child)
                    elif stat.S_ISREG(meta.st_mode) and suffix == ".yaml" and name.lower().endswith(".yml"):
                        issue("INCLUDE_DIR_YML_NOT_EVALUATED", child)
                    elif name.lower().endswith((".yaml", ".yml", ".py")) and not stat.S_ISREG(meta.st_mode):
                        issue("NON_REGULAR_MEMBER", child)
                return result
            finally:
                os.close(fd)
        except (OSError, ScopeError) as exc:
            issue(str(exc) if isinstance(exc, ScopeError) else "DIRECTORY_INACCESSIBLE", directory)
            return []

    def scan_yaml(path: str, scope: str, chain: tuple[str, ...]):
        nonlocal node_count
        if path in chain:
            issue("INCLUDE_CYCLE", path)
            return
        if len(chain) >= MAX_DEPTH:
            issue("INCLUDE_DEPTH_LIMIT", path)
            return
        if (path, scope) in visited:
            return
        visited.add((path, scope))
        data = load(path, scope)
        if data is None:
            return
        try:
            document = yaml.compose(data.decode("utf-8-sig"), Loader=yaml.SafeLoader)
            files[path]["syntax"] = "YAML_NODE_PARSE_OK_NOT_HA_VALIDATED"
        except (yaml.YAMLError, UnicodeError, RecursionError):
            files[path]["syntax"] = "YAML_PARSE_FAILED"
            issue("YAML_PARSE_FAILED", path)
            return

        def walk(node, current_scope: str, ancestry: frozenset[int], depth: int):
            nonlocal node_count
            if node is None:
                return
            node_count += 1
            line = node.start_mark.line + 1
            if node_count > MAX_NODES or depth > MAX_DEPTH:
                issue("YAML_NODE_LIMIT", path, line)
                return
            if id(node) in ancestry:
                issue("YAML_ALIAS_CYCLE", path, line)
                return
            ancestry = ancestry | {id(node)}
            if node.tag == "!secret":
                # Secret names and values intentionally not retained.
                return
            if node.tag in INCLUDES:
                if not isinstance(node, ScalarNode):
                    issue("INCLUDE_INVALID_NODE", path, line)
                    return
                try:
                    # HA directory include syntax permits a single trailing slash.
                    # No path normalization for files, traversal or empty components.
                    value=node.value if node.tag=="!include" else node.value.removesuffix("/")
                    components(value)
                    parent = str(PurePosixPath(path).parent)
                    target = value if parent == "." else parent + "/" + value
                    components(target)
                except ScopeError:
                    issue("INCLUDE_PATH_POLICY_DENIED", path, line)
                    return
                if node.tag == "!include":
                    if not target.lower().endswith((".yaml", ".yml")):
                        issue("INCLUDE_UNSUPPORTED_TYPE", path, line)
                        return
                    targets = [target]
                else:
                    # Candidate set; HA's effective merge/order must be validated
                    # with actual installed loader. Do not infer ownership here.
                    targets = list_candidates(target, ".yaml")
                    if not targets:
                        issue("INCLUDE_DIR_EMPTY_OR_UNAVAILABLE", path, line)
                for child in targets:
                    if len(edges) >= MAX_NODES:
                        issue("INCLUDE_EDGE_LIMIT", path, line)
                        return
                    edges.append({"from": path, "to": child, "tag": node.tag,
                                  "line": line, "scope_candidate": current_scope})
                    scan_yaml(child, current_scope, chain + (path,))
                return
            if node.tag not in {
                "tag:yaml.org,2002:" + value for value in
                ("map", "seq", "str", "int", "float", "bool", "null", "timestamp", "binary")
            }:
                issue("UNSUPPORTED_YAML_TAG", path, line)
                return
            if isinstance(node, MappingNode):
                keys = set()
                for k, v in node.value:
                    if not isinstance(k, ScalarNode):
                        issue("NON_SCALAR_KEY", path, k.start_mark.line + 1)
                        continue
                    if k.tag not in ("tag:yaml.org,2002:str", "tag:yaml.org,2002:merge"):
                        issue("UNSUPPORTED_KEY_TAG", path, k.start_mark.line + 1)
                        continue
                    key = k.value
                    if key in keys or key == "<<":
                        issue("AMBIGUOUS_KEY_OR_MERGE", path, k.start_mark.line + 1)
                    keys.add(key)
                    child_scope = current_scope
                    if current_scope in ("ROOT", "PACKAGES") and key in DOMAINS:
                        child_scope = key.upper()
                    elif current_scope == "HOMEASSISTANT" and key == "packages":
                        child_scope = "PACKAGES"
                    elif current_scope == "ROOT":
                        child_scope = "OTHER"
                    walk(v, child_scope, ancestry, depth + 1)
            elif isinstance(node, SequenceNode):
                for child in node.value:
                    walk(child, current_scope, ancestry, depth + 1)

        try:
            walk(document, scope, frozenset(), 0)
        except RecursionError:
            issue("YAML_DEPTH_LIMIT", path)

    try:
        root_fd = os.open(root, DIR_FLAGS)
    except OSError:
        return {"schema": "hadc.local-source-graph.review.v1",
                "status": "SOURCE_ROOT_UNAVAILABLE", "files": [], "includes": [],
                "issues": [{"code": "SOURCE_ROOT_UNAVAILABLE"}],
                "effective_ha_source_ownership_verified": False,
                "write_authorized": False, "raw_source_exported": False}
    try:
        scan_yaml("configuration.yaml", "ROOT", ())
        # No proof Pyscript is configured or a candidate module actually loads.
        try:
            meta = os.stat("pyscript", dir_fd=root_fd, follow_symlinks=False)
            if not stat.S_ISDIR(meta.st_mode):
                issue("PYSCRIPT_DIRECTORY_UNVERIFIED", "pyscript")
            else:
                for path in list_candidates("pyscript", ".py"):
                    data = load(path, "PYSCRIPT_CANDIDATE")
                    if data is None:
                        continue
                    try:
                        ast.parse(data.decode("utf-8-sig"))
                        files[path]["syntax"] = "PYTHON_AST_OK_NOT_PYSCRIPT_LOADED"
                    except (SyntaxError, UnicodeError, ValueError, RecursionError) as exc:
                        files[path]["syntax"] = "PYTHON_AST_FAILED"
                        issue("PYTHON_AST_FAILED", path, getattr(exc, "lineno", None))
        except FileNotFoundError:
            issue("PYSCRIPT_DIRECTORY_NOT_OBSERVED", "pyscript")
        except OSError:
            issue("PYSCRIPT_DIRECTORY_UNVERIFIED", "pyscript")
    finally:
        os.close(root_fd)
    return {"schema": "hadc.local-source-graph.review.v1",
            "status": "PARTIAL_STATIC_CANDIDATES" if issues else "STATIC_CANDIDATES_ONLY",
            "files": [files[k] for k in sorted(files)], "includes": edges, "issues": issues,
            "effective_ha_source_ownership_verified": False, "write_authorized": False,
            "raw_source_exported": False}
