from __future__ import annotations

import hmac
import json
import logging
import os
import secrets
import ssl
import threading
import time
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import APP_VERSION, DATA_SCHEMA_VERSION, PROTOCOL_VERSION
from .backup import SupervisorBackupClient, SupervisorBackupError
from .scanner import ConfigScanner
from .state import StateStore
from .tls import ensure_tls_material
from .target_identity_probe import TargetIdentityProbe, IngressProbeServer, ProbeError

_LOGGER = logging.getLogger("hadc_companion")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_options(data_root: Path) -> dict[str, int | bool | str]:
    defaults = {
        "scan_interval_minutes": 15,
        "pairing_window_minutes": 10,
        "max_file_size_kb": 2048,
        "enable_local_source_review": False,
        "enable_target_identity_probe": False,
        "enable_installation_anchor": False,
        "enable_source_content_review": False,
        "enable_file_checkpoint": False,
        "enable_extended_file_adapters": False,
        "file_writer_enrollment": "",
    }
    path = data_root / "options.json"
    if not path.exists():
        return defaults

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        _LOGGER.warning("Could not read options.json; using safe defaults.")
        return defaults

    if not isinstance(raw, dict):
        return defaults
    result = dict(defaults)
    for key, value in defaults.items():
        candidate = raw.get(key)
        if type(value) is bool:
            if type(candidate) is bool:
                result[key] = candidate
        elif key == "file_writer_enrollment":
            if isinstance(candidate, str) and len(candidate) == 64:
                result[key] = candidate
        elif type(candidate) is int and candidate > 0:
            result[key] = candidate
    return result


class PairingManager:
    def __init__(self, state: StateStore, window_minutes: int) -> None:
        self._state = state
        self._lock = threading.Lock()
        self._code = f"{secrets.randbelow(1_000_000):06d}"
        self._expires_at = time.monotonic() + (window_minutes * 60)
        self._attempts_remaining = 5
        self._window_minutes = window_minutes

    @property
    def code(self) -> str:
        return self._code

    @property
    def window_minutes(self) -> int:
        return self._window_minutes

    def is_active(self) -> bool:
        with self._lock:
            return bool(self._code) and time.monotonic() <= self._expires_at and self._attempts_remaining > 0

    def pair(self, supplied_code: str) -> str:
        with self._lock:
            if not self._code or time.monotonic() > self._expires_at:
                raise PairingError("PAIRING_WINDOW_EXPIRED", "Pairing window has expired.")
            if self._attempts_remaining <= 0:
                raise PairingError("PAIRING_LOCKED", "Pairing attempts are exhausted.")

            if not hmac.compare_digest(self._code, supplied_code.strip()):
                self._attempts_remaining -= 1
                raise PairingError("PAIRING_CODE_INVALID", "Pairing code is invalid.")

            token = secrets.token_urlsafe(32)
            self._state.set_api_token(token)
            self._code = ""
            self._attempts_remaining = 0
            return token


class PairingError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class CompanionContext:
    def __init__(
        self,
        config_root: Path,
        data_root: Path,
        max_file_size_kb: int,
        scan_interval_minutes: int,
        pairing_window_minutes: int,
        certificate_sha256: str,
        enable_local_source_review: bool = False,
        enable_target_identity_probe: bool = False,
        enable_source_content_review: bool = False,
        supervisor_token: str | None = None,
        enable_file_checkpoint: bool = False,
        enable_installation_anchor: bool = False,
    ) -> None:
        self.config_root = config_root
        self.data_root = data_root
        self.scanner = ConfigScanner(config_root, max_file_size_kb)
        self.state = StateStore(data_root)
        self.pairing = PairingManager(self.state, pairing_window_minutes)
        self.certificate_sha256 = certificate_sha256
        self.backups = SupervisorBackupClient(supervisor_token) if supervisor_token else None
        self.scan_interval_seconds = scan_interval_minutes * 60
        self.inventory_path = data_root / "latest-inventory.json"
        self._scan_lock = threading.Lock()
        self._source_review_lock = threading.Lock()
        self.enable_local_source_review = enable_local_source_review is True
        self.enable_target_identity_probe = enable_target_identity_probe is True
        self.installation_anchor = None
        if self.enable_target_identity_probe and enable_installation_anchor is True:
            from .installation_anchor import InstallationAnchor
            # No remote provisioning or fallback to an ephemeral key.
            self.installation_anchor = InstallationAnchor.open_or_initialize(data_root)
        self.target_probe = TargetIdentityProbe(anchor=self.installation_anchor,
                                                certificate_sha256=certificate_sha256)
        self.enable_file_checkpoint = enable_file_checkpoint is True
        self.writer_slug = None
        from .isolated_broker import CHANNEL
        self.broker=CHANNEL
        if self.broker:
            from .broker_backup import ReaderBackups
            self.writer_slug=self.broker.slug
            self.backups=ReaderBackups(self.broker) if self.broker.backup_available else None
        self.enable_source_content_review = enable_source_content_review is True
        self._inventory_lock = threading.Lock()
        self._latest_inventory: dict[str, Any] | None = None
        self._stop_event = threading.Event()

    def run_scan(self) -> dict[str, Any]:
        with self._scan_lock:
            inventory = self.scanner.scan()
            temporary = self.inventory_path.with_suffix(".tmp")
            with temporary.open("w", encoding="utf-8") as handle:
                json.dump(inventory, handle, ensure_ascii=False, indent=2, sort_keys=True)
                handle.write("\n")
            os.chmod(temporary, 0o600)
            os.replace(temporary, self.inventory_path)
            os.chmod(self.inventory_path, 0o600)
            with self._inventory_lock:
                self._latest_inventory = inventory
            self.state.record_scan(inventory["captured_at"])
            _LOGGER.info(
                "Read-only scan complete: %s files, %s entity-ID candidates, %s issues.",
                inventory["stats"]["files_analyzed"],
                inventory["stats"]["entity_id_candidates"],
                inventory["stats"]["issues"],
            )
            return inventory

    def latest_inventory(self) -> dict[str, Any]:
        with self._inventory_lock:
            if self._latest_inventory is not None:
                return self._latest_inventory

        if self.inventory_path.exists():
            try:
                inventory = json.loads(self.inventory_path.read_text(encoding="utf-8"))
                with self._inventory_lock:
                    self._latest_inventory = inventory
                return inventory
            except (OSError, json.JSONDecodeError):
                pass
        return self.run_scan()

    def background_scanner(self) -> None:
        while not self._stop_event.wait(self.scan_interval_seconds):
            try:
                self.run_scan()
            except Exception:
                _LOGGER.exception("Scheduled read-only scan failed.")

    def stop(self) -> None:
        self._stop_event.set()


class CompanionServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], context: CompanionContext) -> None:
        super().__init__(server_address, CompanionRequestHandler)
        self.context = context


class CompanionRequestHandler(BaseHTTPRequestHandler):
    server: CompanionServer
    protocol_version = "HTTP/1.1"
    server_version = "HADC-Companion"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:
        _LOGGER.info("%s - %s", self.client_address[0], format % args)

    def do_GET(self) -> None:
        if self.path == "/health":
            inventory = self.server.context.latest_inventory()
            self._json(
                HTTPStatus.OK,
                {
                    "status": "healthy" if inventory["status"] != "UNAVAILABLE" else "degraded",
                    "version": APP_VERSION,
                    "protocol_version": PROTOCOL_VERSION,
                    "data_schema_version": DATA_SCHEMA_VERSION,
                    "config_access": "ISOLATED_READER_AND_BROKER" if self.server.context.broker else "READ_ONLY",
                    "inventory_status": inventory["status"],
                    "latest_scan_at": inventory["captured_at"],
                    "backup_checkpoint_available": self.server.context.backups is not None,
                },
            )
            return

        if not self._require_auth():
            return

        if self.path == "/api/v1/adapter-capabilities":
            from .adapter_policy import modules
            self._json(HTTPStatus.OK, modules(self.server.context))
            return

        if self.path == "/api/v1/info":
            inventory = self.server.context.latest_inventory()
            self._json(
                HTTPStatus.OK,
                {
                    "app": "HADC Companion",
                    "version": APP_VERSION,
                    "protocol_version": PROTOCOL_VERSION,
                    "data_schema_version": DATA_SCHEMA_VERSION,
                    "config_access": "ISOLATED_READER_AND_BROKER" if self.server.context.broker else "READ_ONLY",
                    "writer_slug": self.server.context.writer_slug,
                    "paired": self.server.context.state.is_paired,
                    "local_source_review_enabled": self.server.context.enable_local_source_review,
                    "target_identity_probe_enabled": self.server.context.enable_target_identity_probe,
                    "source_content_review_enabled": self.server.context.enable_source_content_review,
                    "pairing_window_active": self.server.context.pairing.is_active(),
                    "certificate_sha256": self.server.context.certificate_sha256,
                    "capabilities": {"filesystem_inventory_v1": True, "backup_checkpoint_v1": self.server.context.backups is not None,
                                     "scalar_revision_v1": bool(self.server.context.broker) and self.server.context.enable_file_checkpoint and
                                     self.server.context.enable_local_source_review and self.server.context.enable_target_identity_probe and
                                     self.server.context.enable_source_content_review and self.server.context.backups is not None,
                                     "scalar_revision_v2": bool(self.server.context.broker) and self.server.context.enable_file_checkpoint and
                                     self.server.context.enable_local_source_review and self.server.context.enable_target_identity_probe and
                                     self.server.context.enable_source_content_review and self.server.context.backups is not None,
                                     "target_file_checkpoint_v1": self.server.context.backups is not None and
                                     self.server.context.enable_local_source_review and self.server.context.enable_target_identity_probe and
                                     self.server.context.enable_source_content_review and self.server.context.enable_file_checkpoint,
                                     "file_backup_evidence_v1": self.server.context.backups is not None and
                                     self.server.context.enable_local_source_review and self.server.context.enable_target_identity_probe and
                                     self.server.context.enable_source_content_review},
                    "supervisor_access": "BACKUP_ROLE_ONLY" if self.server.context.backups is not None else "UNAVAILABLE",
                    "inventory": {
                        "schema": inventory["schema"],
                        "status": inventory["status"],
                        "captured_at": inventory["captured_at"],
                        "stats": inventory["stats"],
                    },
                },
            )
            return

        if self.path == "/api/v1/local-source-review":
            context = self.server.context
            if not context.enable_local_source_review:
                self._error(HTTPStatus.FORBIDDEN, "SOURCE_REVIEW_NOT_ENABLED", "Local metadata review is disabled.")
                return
            if not context._source_review_lock.acquire(blocking=False):
                self._error(HTTPStatus.CONFLICT, "SOURCE_REVIEW_BUSY", "A local source review is already running.")
                return
            try:
                from .source_graph_review import discover
                first = discover(context.config_root)
                second = discover(context.config_root)
                if first != second:
                    self._error(HTTPStatus.CONFLICT, "SOURCE_REVIEW_CHANGED", "Source graph changed during review.")
                    return
                self._json(HTTPStatus.OK, {
                    "schema": "hadc.companion-local-source-review.v1",
                    "captured_at": utc_now(),
                    "config_access": "READ_ONLY",
                    "same_graph_observed_twice": True,
                    "target_identity_verified": False,
                    "ai_export_authorized": False,
                    "write_authorized": False,
                    "graph": second,
                })
            except Exception:
                self._error(HTTPStatus.SERVICE_UNAVAILABLE, "SOURCE_REVIEW_UNAVAILABLE", "Local source review unavailable.")
            finally:
                context._source_review_lock.release()
            return

        if self.path == "/api/v1/inventory":
            self._json(HTTPStatus.OK, self.server.context.latest_inventory())
            return

        if self.path == "/api/v1/coverage":
            inventory = self.server.context.latest_inventory()
            self._json(
                HTTPStatus.OK,
                {
                    "schema": inventory["schema"],
                    "captured_at": inventory["captured_at"],
                    "coverage": inventory["coverage"],
                    "issues": inventory["issues"],
                },
            )
            return

        if self.path == "/api/v1/backups":
            if not self._require_backup_capability(): return
            try:
                backups = self.server.context.backups.list_backups()
            except SupervisorBackupError as exc:
                self._backup_error(exc); return
            self._json(HTTPStatus.OK, {"backups": backups}); return

        for suffix in ("/info", "/integrity", "/download"):
            if self.path.startswith("/api/v1/backups/") and self.path.endswith(suffix):
                if not self._require_backup_capability(): return
                slug = self.path[len("/api/v1/backups/"):-len(suffix)]
                if suffix == "/download":
                    self._stream_backup(slug); return
                try:
                    key, value = ("backup", self.server.context.backups.get_backup(slug)) if suffix == "/info" else (
                        "integrity", self.server.context.backups.compute_download_sha256(slug))
                except (SupervisorBackupError, ValueError) as exc:
                    self._backup_error(exc); return
                self._json(HTTPStatus.OK, {key: value}); return

        self._error(HTTPStatus.NOT_FOUND, "NOT_FOUND", "Endpoint not found.")

    def do_POST(self) -> None:
        if self.path == "/api/v1/pair":
            try:
                payload = self._read_json()
            except ValueError as exc:
                self._error(HTTPStatus.BAD_REQUEST, "INVALID_JSON", str(exc))
                return

            code = payload.get("code")
            if not isinstance(code, str):
                self._error(HTTPStatus.BAD_REQUEST, "PAIRING_CODE_REQUIRED", "Pairing code is required.")
                return

            try:
                token = self.server.context.pairing.pair(code)
            except PairingError as exc:
                status = HTTPStatus.TOO_MANY_REQUESTS if exc.code == "PAIRING_LOCKED" else HTTPStatus.UNAUTHORIZED
                self._error(status, exc.code, str(exc))
                return

            _LOGGER.info("Desktop pairing completed. Existing Companion API token, if any, has been rotated.")
            self._json(
                HTTPStatus.OK,
                {
                    "api_token": token,
                    "token_type": "Bearer",
                    "protocol_version": PROTOCOL_VERSION,
                    "certificate_sha256": self.server.context.certificate_sha256,
                    "note": "The API token is returned once. Store it in Windows Credential Manager.",
                },
            )
            return

        if not self._require_auth():
            return

        if self.path in ("/api/v1/target-probe/begin", "/api/v1/target-probe/finish"):
            context = self.server.context
            if not context.enable_target_identity_probe:
                self._error(HTTPStatus.FORBIDDEN, "TARGET_PROBE_DISABLED", "Target probe disabled.")
                return
            try:
                payload = self._read_json(max_bytes=1024, strict=True)
                # Bind to the actual authenticated token, not a caller-supplied
                # hash or a potentially rotated pairing snapshot.
                import hashlib
                token = self.headers.get("Authorization", "").partition(" ")[2]
                pairing = hashlib.sha256(token.encode("utf-8")).hexdigest()
                if not context.state.verify_api_token(token):
                    raise ProbeError("PAIRING_CHANGED")
                operation = (context.target_probe.begin if self.path.endswith("/begin")
                             else context.target_probe.finish)
                result = operation(payload, pairing)
                if not context.state.verify_api_token(token):
                    raise ProbeError("PAIRING_CHANGED")
                self._json(HTTPStatus.OK, result)
            except ProbeError as exc:
                self._error(HTTPStatus.CONFLICT, str(exc), "Target correlation not established.")
            except (ValueError, OSError):
                self._error(HTTPStatus.BAD_REQUEST, "PROBE_BODY_INVALID", "Invalid target probe request.")
            return

        if self.path == "/api/v1/target-source-review":
            context = self.server.context
            if not context.enable_local_source_review or not context.enable_target_identity_probe:
                self._error(HTTPStatus.FORBIDDEN, "SOURCE_REVIEW_NOT_ENABLED", "Source review disabled.")
                return
            if not context._source_review_lock.acquire(blocking=False):
                self._error(HTTPStatus.CONFLICT, "SOURCE_REVIEW_BUSY", "Source review already running.")
                return
            try:
                import hashlib
                from .source_content_review import collect
                payload = self._read_json(max_bytes=1024, strict=True)
                token = self.headers.get("Authorization", "").partition(" ")[2]
                if not context.state.verify_api_token(token):
                    raise ProbeError("PAIRING_CHANGED")
                pairing = hashlib.sha256(token.encode("utf-8")).hexdigest()
                context.target_probe.take_read_review(payload,pairing)
                review = collect(context.config_root, include_content=context.enable_source_content_review)
                if not context.state.verify_api_token(token):
                    raise ProbeError("PAIRING_CHANGED")
                result = {**review, **payload, "captured_at":utc_now(), "config_access":"READ_ONLY"}
                # Limit the actual serialized response, not only source bytes.
                if len(json.dumps(result,ensure_ascii=False).encode("utf-8")) > 2*1024*1024:
                    raise ProbeError("SOURCE_REVIEW_RESPONSE_LIMIT")
                status, reply = HTTPStatus.OK, result
            except ProbeError as exc:
                status, reply = HTTPStatus.CONFLICT, {"error": {"code": str(exc), "message": "Target-bound local source review unavailable."}}
            except (ValueError,UnicodeError,RecursionError,TimeoutError):
                status, reply = HTTPStatus.BAD_REQUEST, {"error": {"code": "SOURCE_REVIEW_REQUEST_INVALID", "message": "Invalid source review request."}}
            except Exception:
                status, reply = HTTPStatus.SERVICE_UNAVAILABLE, {"error": {"code": "SOURCE_REVIEW_UNAVAILABLE", "message": "Source review unavailable."}}
            finally:
                context._source_review_lock.release()
            self._json(status, reply)
            return

        if self.path in ("/api/v1/target-file-candidate-review", "/api/v1/target-file-adapter-review"):
            context = self.server.context
            if not (context.enable_local_source_review and context.enable_target_identity_probe and context.enable_source_content_review):
                self._error(HTTPStatus.FORBIDDEN, "FILE_CANDIDATE_REVIEW_NOT_ENABLED", "Local file candidate review is disabled.")
                return
            if not context._source_review_lock.acquire(blocking=False):
                self._error(HTTPStatus.CONFLICT, "SOURCE_REVIEW_BUSY", "Local source review is already running.")
                return
            try:
                import hashlib
                from .file_bundle_review import prepare, MAX_PROPOSAL_BYTES, validate_operations
                from .file_candidate_review import CandidateError
                payload = self._read_json(max_bytes=MAX_PROPOSAL_BYTES+1024, strict=True)
                if set(payload) != {'target_sha256','challenge_sha256','proposal'}:
                    raise ProbeError('FILE_CANDIDATE_REQUEST_INVALID')
                token = self.headers.get('Authorization','').partition(' ')[2]
                if not context.state.verify_api_token(token): raise ProbeError('PAIRING_CHANGED')
                pairing = hashlib.sha256(token.encode('utf-8')).hexdigest()
                context.target_probe.take_read_review({k:payload[k] for k in ('target_sha256','challenge_sha256')},pairing)
                validate_operations(payload['proposal'])
                review=prepare(context.config_root,payload['proposal'],payload['target_sha256'])
                receipt = {**review.report(), 'captured_at':utc_now(), 'config_access':'READ_ONLY'}
                if self.path == "/api/v1/target-file-adapter-review":
                    from .adapter_policy import assess
                    try:
                        scoped = assess(context.config_root, payload['proposal'], payload['target_sha256'], observed_entities=None,
                                        allow_extended=load_options(context.data_root)["enable_extended_file_adapters"] is True)
                        bindings = [(f['source_id_sha256'],f['original_sha256'],f['candidate_sha256']) for f in receipt['files']]
                        if bindings != [(f['source'],f['original'],f['candidate']) for f in scoped['files']]:
                            raise ProbeError('SCOPE_GRAPH_CHANGED')
                        deps = sorted({entity for f in scoped['files'] for entity in f['dependencies']})
                        code = 'SCOPED_STRUCTURE_OBSERVED'
                    except CandidateError as error:
                        if str(error) not in {'SCOPE_EXECUTABLE_OR_ADAPTER_UNQUALIFIED','SCOPE_INCLUDE_OWNER_UNPROVEN',
                            'SCOPE_EDIT_UNQUALIFIED','SCOPE_TEMPLATE_EXPRESSION_UNQUALIFIED','SCOPE_GRAPH_INCOMPLETE','SCOPE_EXTENDED_ADAPTERS_NOT_ENABLED',
                            'SCOPE_DEPENDENCY_CHANGED','SCOPE_RUNTIME_IDENTITY_UNCONFIRMED','SCOPE_RUNTIME_NOT_UNIQUE',
                            'SCOPE_INCLUDE_LIST_REQUIRED','REVISION_OS_SCOPE_UNAVAILABLE'}:
                            raise
                        code, deps = str(error), []
                    receipt = {'candidate':receipt, 'policy':{'code':code, 'dependencies':deps, 'write_authorized':False}}
                if not context.state.verify_api_token(token): raise ProbeError('PAIRING_CHANGED')
                status, reply = HTTPStatus.OK, receipt
            except (ProbeError,CandidateError) as exc:
                status, reply = HTTPStatus.CONFLICT, {"error":{"code":str(exc),"message":"File candidate review blocked. No HA change."}}
            except (ValueError,UnicodeError,RecursionError,TimeoutError):
                status, reply = HTTPStatus.BAD_REQUEST, {"error":{"code":"FILE_CANDIDATE_REQUEST_INVALID","message":"Invalid file candidate request."}}
            except Exception:
                status, reply = HTTPStatus.SERVICE_UNAVAILABLE, {"error":{"code":"FILE_CANDIDATE_REVIEW_UNAVAILABLE","message":"File candidate review unavailable."}}
            finally:
                context._source_review_lock.release()
            self._json(status,reply)
            return

        if self.path == "/api/v1/scalar-revision" and self.server.context.broker is not None:
            from .file_candidate_review import CandidateError,digest
            from .file_bundle_review import exact
            ctx=self.server.context
            if not ctx._source_review_lock.acquire(blocking=False):
                self._error(HTTPStatus.CONFLICT,"SOURCE_REVIEW_BUSY","Read current history.")
                return
            try:
                body=self._read_json(max_bytes=1024*1024,strict=True)
                if not exact(body,("action","target_sha256","challenge_sha256","public_key","call")):
                    raise CandidateError("REVISION_REQUEST_FIELDS")
                token=self.headers.get("Authorization","").removeprefix("Bearer ")
                ctx.target_probe.take_read_review({k:body[k] for k in ("target_sha256","challenge_sha256")},digest(token.encode()))
                op="scalar"
                result=ctx.broker.call({"op":op,"target":body["target_sha256"],"token":token,"body":{k:body[k] for k in ("action","call","public_key")}})
                if not ctx.state.verify_api_token(token):raise CandidateError("PAIRING_CHANGED")
                status, reply = HTTPStatus.OK, result
            except (CandidateError,ProbeError) as e:
                status, reply = HTTPStatus.CONFLICT, {"error": {"code": str(e), "message": "Read the revision history before acting."}}
            except Exception:
                status, reply = HTTPStatus.CONFLICT, {"error": {"code": "REVISION_REQUEST_UNCONFIRMED", "message": "Read the revision history before acting."}}
            finally:
                ctx._source_review_lock.release()
            self._json(status, reply)
            return

        if self.path in ("/api/v1/target-file-checkpoint", "/api/v1/target-file-history"):
            context = self.server.context
            if not (context.enable_local_source_review and context.enable_target_identity_probe and context.enable_source_content_review):
                self._error(HTTPStatus.FORBIDDEN, "PILOT_DISABLED", "File pilot is disabled.")
                return
            creating = self.path.endswith("checkpoint")
            if creating and not context.enable_file_checkpoint:
                self._error(HTTPStatus.FORBIDDEN,"FILE_CHECKPOINT_DISABLED","Enable the dedicated file checkpoint option in Companion.")
                return
            if creating and not self._require_backup_capability(): return
            if not context._source_review_lock.acquire(blocking=False):
                self._error(HTTPStatus.CONFLICT, "SOURCE_REVIEW_BUSY", "Read history after the current operation.")
                return
            try:
                import hashlib
                from .file_candidate_review import CandidateError
                from .file_checkpoint import create, Journal
                from .file_bundle_review import MAX_PROPOSAL_BYTES, validate_operations
                body = self._read_json(max_bytes=MAX_PROPOSAL_BYTES + 8192 if creating else 1024, strict=True)
                fields = {"target_sha256", "challenge_sha256"}
                if set(body) != (fields | {"checkpoint"} if creating else fields):
                    raise ProbeError("CHECKPOINT_SCHEMA_INVALID")
                token = self.headers.get("Authorization", "").partition(" ")[2]
                def paired(): return context.state.verify_api_token(token)
                if not paired(): raise ProbeError("PAIRING_CHANGED")
                context.target_probe.take_read_review({k:body[k] for k in fields}, hashlib.sha256(token.encode()).hexdigest())
                target = body["target_sha256"]
                if creating and isinstance(body["checkpoint"], dict):
                    validate_operations(body["checkpoint"].get("proposal"))
                if context.broker:
                    result=context.broker.call({"op":"checkpoint" if creating else "history","target":target,"token":token,"body":body.get("checkpoint",{})})
                elif creating:
                    result = create(context.config_root, context.data_root, context.backups, body["checkpoint"], target, paired)
                else:
                    result = {"schema":"hadc.file-history.v1", "target":target, "operations":Journal(context.data_root).history(target)}
                if not paired(): raise ProbeError("PAIRING_CHANGED")
                status, reply = HTTPStatus.OK, result
            except (ProbeError, CandidateError) as exc:
                status, reply = HTTPStatus.CONFLICT, {"error": {"code": str(exc), "message": "Verify the operation history before a new request."}}
            except Exception:
                status, reply = HTTPStatus.SERVICE_UNAVAILABLE, {"error": {"code": "FILE_CHECKPOINT_UNAVAILABLE", "message": "Verify the operation history."}}
            finally:
                context._source_review_lock.release()
            self._json(status, reply)
            return

        if self.path == "/api/v1/target-file-backup-evidence":
            context = self.server.context
            if not (context.enable_local_source_review and context.enable_target_identity_probe and context.enable_source_content_review):
                self._error(HTTPStatus.FORBIDDEN, "FILE_BACKUP_REVIEW_NOT_ENABLED", "File backup review disabled.")
                return
            if not self._require_backup_capability(): return
            if not context._source_review_lock.acquire(blocking=False):
                self._error(HTTPStatus.CONFLICT, "SOURCE_REVIEW_BUSY", "Source review already running.")
                return
            try:
                import hashlib
                from .file_backup_evidence import verify
                from .file_bundle_review import MAX_PROPOSAL_BYTES
                from .file_candidate_review import CandidateError
                payload = self._read_json(max_bytes=MAX_PROPOSAL_BYTES+8192, strict=True)
                if set(payload) != {'target_sha256','challenge_sha256','evidence'}:
                    raise ProbeError('FILE_BACKUP_REQUEST_INVALID')
                token = self.headers.get('Authorization','').partition(' ')[2]
                def paired(): return context.state.verify_api_token(token)
                if not paired(): raise ProbeError('PAIRING_CHANGED')
                pairing = hashlib.sha256(token.encode('utf-8')).hexdigest()
                context.target_probe.take_read_review({k:payload[k] for k in ('target_sha256','challenge_sha256')},pairing)
                result = verify(context.config_root,context.backups,payload['evidence'],payload['target_sha256'],paired)
                if not paired(): raise ProbeError('PAIRING_CHANGED')
                status, reply = HTTPStatus.OK, {**result,'captured_at':utc_now(),'config_access':'READ_ONLY'}
            except (ProbeError,CandidateError) as exc:
                status, reply = HTTPStatus.CONFLICT, {"error":{"code":str(exc),"message":"Backup evidence blocked. No HA change."}}
            except (ValueError,UnicodeError,RecursionError):
                status, reply = HTTPStatus.BAD_REQUEST, {"error":{"code":"FILE_BACKUP_REQUEST_INVALID","message":"Invalid backup evidence request."}}
            except Exception:
                status, reply = HTTPStatus.SERVICE_UNAVAILABLE, {"error":{"code":"FILE_BACKUP_EVIDENCE_UNAVAILABLE","message":"Backup evidence unavailable. No automatic retry."}}
            finally:
                context._source_review_lock.release()
            self._json(status,reply)
            return

        if self.path == "/api/v1/scan":
            try:
                inventory = self.server.context.run_scan()
            except Exception as exc:
                _LOGGER.exception("On-demand scan failed.")
                self._error(HTTPStatus.INTERNAL_SERVER_ERROR, "SCAN_FAILED", str(exc))
                return

            self._json(
                HTTPStatus.OK,
                {
                    "status": inventory["status"],
                    "captured_at": inventory["captured_at"],
                    "stats": inventory["stats"],
                },
            )
            return

        # Preserved protected full-backup route from published 0.2.0. It grants
        # no configuration write, file-activation or restore authority.
        if self.path == "/api/v1/checkpoints":
            if not self._require_backup_capability(): return
            try:
                payload = self._read_json(strict=True)
                if set(payload) != {"name", "password"} or not all(isinstance(payload[k], str) for k in payload):
                    raise ValueError("Invalid checkpoint request.")
                backup = self.server.context.backups.create_full_backup(payload["name"], payload["password"])
            except (SupervisorBackupError, ValueError) as exc:
                self._backup_error(exc); return
            self._json(HTTPStatus.CREATED, {"status": "CREATED", "backup": backup, "policy": {
                "type": "full", "compressed": True, "local_supervisor_storage": True,
                "database_included": True, "password_required": True}})
            return

        self._error(HTTPStatus.NOT_FOUND, "NOT_FOUND", "Endpoint not found.")

    def _require_auth(self) -> bool:
        header = self.headers.get("Authorization", "")
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not self.server.context.state.verify_api_token(token):
            self._error(HTTPStatus.UNAUTHORIZED, "AUTH_REQUIRED", "Valid Companion bearer token required.")
            return False
        return True

    def _require_backup_capability(self) -> bool:
        if self.server.context.backups is None:
            self._error(HTTPStatus.SERVICE_UNAVAILABLE, "BACKUP_CAPABILITY_UNAVAILABLE", "Companion has no Supervisor backup role/token.")
            return False
        return True

    def _backup_error(self, exc: Exception) -> None:
        # Do not reflect Supervisor errors, backup credentials or raw request data.
        if isinstance(exc, SupervisorBackupError):
            allowed = {"SUPERVISOR_CONTRACT_INVALID", "SUPERVISOR_UNREACHABLE", "SUPERVISOR_INVALID_JSON", "SUPERVISOR_REQUEST_FAILED", "SUPERVISOR_HTTP_ERROR"}
            code = exc.code if exc.code in allowed else "SUPERVISOR_REQUEST_FAILED"
            status = HTTPStatus.SERVICE_UNAVAILABLE if code == "SUPERVISOR_UNREACHABLE" else HTTPStatus.BAD_GATEWAY
            self._error(status, code, "Supervisor backup operation failed; check local HA backup status before retry.")
        else:
            self._error(HTTPStatus.BAD_REQUEST, "BACKUP_REQUEST_INVALID", "Invalid backup request.")

    def _stream_backup(self, slug: str) -> None:
        try:
            response = self.server.context.backups.open_download(slug)
        except (SupervisorBackupError, ValueError) as exc:
            self._backup_error(exc); return
        try:
            length = response.headers.get("Content-Length")
            self.send_response(HTTPStatus.OK.value)
            self.send_header("Content-Type", "application/x-tar")
            if length and length.isascii() and length.isdecimal(): self.send_header("Content-Length", length)
            self.send_header("Content-Disposition", f'attachment; filename="home-assistant-backup-{slug}.tar"')
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            self.end_headers()
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk: break
                self.wfile.write(chunk)
        finally:
            response.close()

    def _read_json(self, max_bytes: int = 16 * 1024, *, strict: bool = False) -> dict[str, Any]:
        if strict and (self.headers.get("Transfer-Encoding") is not None or len(self.headers.get_all("Content-Length",[])) != 1):
            raise ValueError("Invalid request framing.")
        raw_length = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_length)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length.") from exc
        if length < 0 or length > max_bytes:
            raise ValueError("Request body exceeds size limit.")
        raw = self.rfile.read(length)
        if not raw:
            return {}
        def unique(pairs):
            result={}
            for key,value in pairs:
                if key in result: raise ValueError("Duplicate JSON field.")
                result[key]=value
            return result
        def invalid_constant(_): raise ValueError("Nonfinite JSON constant.")
        try:
            payload = json.loads(raw.decode("utf-8"), **({'object_pairs_hook':unique,'parse_constant':invalid_constant} if strict else {}))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Request body must be UTF-8 JSON.") from exc
        if not isinstance(payload, dict):
            raise ValueError("JSON root must be an object.")
        return payload

    def _json(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status.value)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def _error(self, status: HTTPStatus, code: str, message: str) -> None:
        self._json(status, {"error": {"code": code, "message": message}})


def run() -> None:
    logging.basicConfig(
        level=os.environ.get("HADC_LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    config_root = Path(os.environ.get("HADC_CONFIG_ROOT", "/homeassistant"))
    data_root = Path(os.environ.get("HADC_DATA_ROOT", "/data"))
    listen_host = os.environ.get("HADC_LISTEN_HOST", "0.0.0.0")
    listen_port = int(os.environ.get("HADC_LISTEN_PORT", "18091"))

    data_root.mkdir(parents=True, exist_ok=True)
    options = load_options(data_root)
    cert_path, key_path, certificate_fingerprint = ensure_tls_material(data_root)

    context = CompanionContext(
        config_root=config_root,
        data_root=data_root,
        max_file_size_kb=options["max_file_size_kb"],
        scan_interval_minutes=options["scan_interval_minutes"],
        pairing_window_minutes=options["pairing_window_minutes"],
        certificate_sha256=certificate_fingerprint,
        enable_local_source_review=options["enable_local_source_review"] is True,
        enable_target_identity_probe=options["enable_target_identity_probe"] is True,
        enable_installation_anchor=options["enable_installation_anchor"] is True,
        enable_file_checkpoint=options["enable_file_checkpoint"] is True,
        enable_source_content_review=options["enable_source_content_review"] is True,
        supervisor_token=os.environ.get("SUPERVISOR_TOKEN"),
    )

    _LOGGER.info(
        "Starting HADC Companion %s · protocol v%s · data schema v%s.",
        APP_VERSION,
        PROTOCOL_VERSION,
        DATA_SCHEMA_VERSION,
    )
    _LOGGER.info("TLS certificate SHA-256: %s", certificate_fingerprint)
    _LOGGER.warning(
        "PAIRING CODE: %s · valid for %s minutes. Pairing rotates any existing Desktop token.",
        context.pairing.code,
        context.pairing.window_minutes,
    )

    context.run_scan()

    scanner_thread = threading.Thread(
        target=context.background_scanner,
        name="hadc-background-scanner",
        daemon=True,
    )
    scanner_thread.start()

    server = CompanionServer((listen_host, listen_port), context)
    tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
    tls_context.load_cert_chain(certfile=cert_path, keyfile=key_path)
    server.socket = tls_context.wrap_socket(server.socket, server_side=True)

    ingress = None
    if context.enable_target_identity_probe:
        ingress = IngressProbeServer(("0.0.0.0", 8099), context)
        threading.Thread(target=ingress.serve_forever, name="hadc-ingress-probe", daemon=True).start()
    _LOGGER.info("HTTPS API listening on %s:%s.", listen_host, listen_port)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        context.stop()
        if ingress is not None:
            ingress.shutdown()
            ingress.server_close()
        server.shutdown()
        server.server_close()
