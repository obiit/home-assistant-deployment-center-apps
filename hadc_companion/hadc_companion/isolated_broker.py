"""Separate permanently confined reader and file worker for the ordinary Supervisor app."""
import ctypes
import hmac
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import sys
import threading
from .broker_trust import decode, enrollment, installed_mount, mount_evidence, strict_json
from .scoped_file_revision import need
from .file_bundle_review import canonical, exact, hash_ok, prepare
from .file_candidate_review import CandidateError, digest
from .file_checkpoint import Journal, create
from .tls import certificate_sha256

ROOT=Path("/homeassistant")
DATA=Path("/data")
FLAGS=("enable_local_source_review","enable_source_content_review","enable_target_identity_probe","enable_file_checkpoint")
LIMIT=1100*1024
CHANNEL=None
SLUG=re.compile(r"[a-z0-9]+_hadc_companion\Z")
LEAVES={"rest.yaml","template.yaml","templates.yaml","sensors.yaml","sensor.yaml"}

def scope_path(path):
    parent,_,leaf=path.rpartition("/")
    return (re.fullmatch(r"pyscript/[a-z][a-z0-9_]{0,47}\.py",path,re.ASCII) is not None or
        parent in {"","rest","template","templates","sensors","hadc-managed"} and
        (leaf in LEAVES or parent=="hadc-managed" and re.fullmatch(r"[a-z][a-z0-9_-]{0,63}\.yaml",leaf) is not None))

def scope(root,proposal,target,allow_extended=False):
    from .file_bundle_review import validate_operations
    validate_operations(proposal)
    need(isinstance(proposal,dict) and isinstance(proposal.get("files"),list) and all(
        isinstance(op,dict) and op.get("operation") in {"EDIT_TEMPLATE_SCALARS","REPLACE_YAML_NODES","REPLACE_PYSCRIPT","CREATE_TEMPLATE_FILE"} for op in proposal["files"]),
        "SCOPE_EXECUTABLE_OR_ADAPTER_UNQUALIFIED")
    bundle=prepare(root,proposal,target)
    need(all(scope_path(c.binding.relative_path) for c in bundle.candidates),"REVISION_OS_SCOPE_UNAVAILABLE")
    need(allow_extended is True or all(c.binding.scope not in {"REST","PYSCRIPT_CANDIDATE"} and not c.binding.absent for c in bundle.candidates),"SCOPE_EXTENDED_ADAPTERS_NOT_ENABLED")
    from .adapter_policy import source_effects
    from .file_candidate_review import _read
    for op,c in zip(proposal["files"],bundle.candidates,strict=True):
        if op['operation']=='CREATE_TEMPLATE_FILE':
            need(c.binding.absent and allow_extended is True,'SCOPE_EXTENDED_ADAPTERS_NOT_ENABLED')
            source_effects(c.binding.relative_path,c.binding.scope,None,c.candidate_bytes)
        if op["operation"] in {"REPLACE_YAML_NODES","REPLACE_PYSCRIPT"}:
            need((op["operation"]=="REPLACE_YAML_NODES" and c.binding.scope in {"TEMPLATE","REST"}) or
                 (op["operation"]=="REPLACE_PYSCRIPT" and c.binding.scope=="PYSCRIPT_CANDIDATE"),"SCOPE_TEMPLATE_REQUIRED")
            effects=source_effects(c.binding.relative_path,c.binding.scope,_read(root,c.binding),c.candidate_bytes)
            need(not any(row[2]=="absent" for row in effects),"SCOPE_REST_REMOVE_REQUIRES_RESTORE")
    return bundle

def attr():
    p=Path("/proc/self/attr/apparmor/current")
    return p if p.exists() else Path("/proc/self/attr/current")

def label():
    return attr().read_text().rstrip("\x00\n")

def enter(parent,role):
    need(SLUG.fullmatch(parent) and role in ("reader","broker") and label()==parent+" (enforce)","REVISION_APPARMOR_REQUIRED")
    command=("changeprofile "+parent+"//"+role).encode()
    with attr().open("wb",buffering=0) as f:
        need(f.write(command)==len(command),"REVISION_PROFILE_TRANSITION_FAILED")
    need(label()==parent+"//"+role+" (enforce)","REVISION_PROFILE_TRANSITION_FAILED")
    libc=ctypes.CDLL(None,use_errno=True)
    need(libc.prctl(4,0,0,0,0)==0 and libc.prctl(38,1,0,0,0)==0,"REVISION_PROCESS_ISOLATION_FAILED")

def recv(pipe):
    def read(n):
        result=bytearray()
        while len(result)<n:
            block=pipe.recv(min(65536,n-len(result)))
            if not block:raise EOFError
            result.extend(block)
        return bytes(result)
    size=struct.unpack("!I",read(4))[0]
    need(1<=size<=LIMIT,"REVISION_IPC_SIZE")
    return strict_json(read(size))

def send(pipe,value):
    wire=canonical(value)
    need(1<=len(wire)<=LIMIT,"REVISION_IPC_SIZE")
    pipe.sendall(struct.pack("!I",len(wire))+wire)

class Channel:
    def __init__(self,pipe,slug):
        self.pipe,self.slug,self.lock=pipe,slug,threading.Lock()
    def call(self,request,*,archive=False):
        with self.lock:
            try:
                send(self.pipe,request)
                reply=recv(self.pipe)
                if archive and "result" in reply:
                    from .broker_backup import receive_archive
                    return receive_archive(self.pipe,reply["result"])
            except (OSError,EOFError,ValueError,CandidateError):
                self.pipe.close()
                raise CandidateError("REVISION_BROKER_OUTCOME_UNCONFIRMED") from None
            if "fault" in reply:raise CandidateError(reply["fault"])
            return reply["result"]

def dispatch(parent,request,backups):
    from .app import load_options
    need(exact(request,("op","target","token","body")) and hash_ok(request["target"]) and isinstance(request["token"],str) and
         1<=len(request["token"])<=512,"REVISION_REQUEST_FIELDS")
    slug,mount=installed_mount(ordinary=True)
    need(slug==parent and backups and backups.protected_writer_identity(slug),"REVISION_PROTECTED_APP_REQUIRED")
    target,body=request["target"],request["body"]
    pairing=digest(request["token"].encode())
    def paired():
        return (all(load_options(DATA)[k] is True for k in FLAGS) and installed_mount(ordinary=True)==(slug,mount) and
                hmac.compare_digest(str(json.loads((DATA/"state.json").read_text()).get("api_token_sha256","")),pairing))
    need(paired(),"PAIRING_CHANGED")
    private=DATA/"isolated-ledger"
    private.mkdir(mode=0o700,exist_ok=True)
    st=private.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and not st.st_mode&0o077,"REVISION_PRIVATE_STORE_REQUIRED")
    if request["op"]=="history":
        return {"schema":"hadc.file-history.v1","target":target,"operations":Journal(private).history(target)}
    def extended():return load_options(DATA)["enable_extended_file_adapters"] is True
    if request["op"]=="checkpoint":
        bundle=scope(ROOT,body["proposal"],target,allow_extended=extended())
        requires_extended=any(c.binding.scope in {"REST","PYSCRIPT_CANDIDATE"} or c.binding.absent for c in bundle.candidates)
        return create(ROOT,private,backups,body,target,lambda:paired() and (not requires_extended or extended()))
    need(request["op"] == "scalar" and exact(body,("action","call","public_key")),"REVISION_REQUEST_FIELDS")
    key=decode(body["public_key"],128)
    expected=enrollment(target,certificate_sha256(DATA/"tls/cert.pem"),pairing,digest(key))
    def trusted():
        return paired() and hmac.compare_digest(load_options(DATA)["file_writer_enrollment"],expected) and backups.protected_writer_identity(slug)
    need(trusted(),"REVISION_DESKTOP_ENROLLMENT_REQUIRED")
    if request["op"]=="scalar":
        from .scalar_writer import operate
        return operate(ROOT,private,target,key,mount,body["action"],body["call"],trusted,backups,
                       lambda:json.loads((DATA/"options.json").read_text()).get("approved_source_ids",[]),extended)
    raise CandidateError("REVISION_REQUEST_FIELDS")

def worker(pipe,parent):
    from .backup import SupervisorBackupClient
    enter(parent,"broker")
    backups=SupervisorBackupClient(os.environ["SUPERVISOR_TOKEN"]) if os.getenv("SUPERVISOR_TOKEN") else None
    send(pipe,{"ready":label(),"backups":backups is not None})
    while True:
        try:request=recv(pipe)
        except EOFError:return
        try:
            if isinstance(request,dict) and "backup" in request:
                from .broker_backup import serve
                serve(pipe,request,backups,send)
                continue
            response={"result":dispatch(parent,request,backups)}
        except CandidateError as e:
            code=str(e)
            response={"fault":code if re.fullmatch("[A-Z][A-Z0-9_]{1,90}",code) else "REVISION_REQUEST_UNCONFIRMED"}
        except Exception:response={"fault":"REVISION_REQUEST_UNCONFIRMED"}
        send(pipe,response)

def start():
    global CHANNEL
    if not ROOT.is_dir() or os.statvfs(ROOT).f_flag&os.ST_RDONLY:return
    need(Path(os.environ.get("HADC_CONFIG_ROOT",str(ROOT)))==ROOT and Path(os.environ.get("HADC_DATA_ROOT",str(DATA)))==DATA,"REVISION_SUPERVISOR_BIND_MISMATCH")
    parent=label().removesuffix(" (enforce)")
    need(SLUG.fullmatch(parent) and label()==parent+" (enforce)","REVISION_APPARMOR_REQUIRED")
    need(mount_evidence(ROOT,DATA,Path("/proc/self/mountinfo").read_text(),ordinary=True)[0]==parent,"REVISION_SUPERVISOR_BIND_MISMATCH")
    reader,broker=socket.socketpair()
    if os.fork()==0:
        reader.close()
        try:worker(broker,parent)
        finally:broker.close();os._exit(0)
    broker.close()
    reader.set_inheritable(True)
    # exec clears the inherited environment block and Python heap before this process opens a listener.
    allowed = ("PATH","PYTHONPATH","PYTHONDONTWRITEBYTECODE","PYTHONUNBUFFERED","LANG","LC_ALL","TZ",
               "HADC_COMPANION_VERSION","HADC_CONFIG_ROOT","HADC_DATA_ROOT","HADC_LISTEN_HOST","HADC_LISTEN_PORT")
    env = {k:os.environ[k] for k in allowed if k in os.environ}
    os.execve(sys.executable,[sys.executable,"-m","hadc_companion._reader",str(reader.fileno())],env)

def start_reader(fd):
    global CHANNEL
    parent=label().removesuffix(" (enforce)")
    reader=socket.socket(fileno=fd)
    try:
        need(not os.getenv("SUPERVISOR_TOKEN") and reader.family==socket.AF_UNIX,"REVISION_READER_CONTEXT_INVALID")
        reader.set_inheritable(False)
        reader.settimeout(8)
        enter(parent,"reader")
        ready=recv(reader)
        need(exact(ready,("ready","backups")) and ready["ready"]==parent+"//broker (enforce)" and
             type(ready["backups"]) is bool,"REVISION_BROKER_UNAVAILABLE")
        reader.settimeout(3700)
        CHANNEL=Channel(reader,parent)
        CHANNEL.backup_available=ready["backups"]
    except BaseException:
        reader.close()
        raise
