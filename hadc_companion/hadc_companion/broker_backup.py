"""The network reader gets typed backup calls and a one-way archive stream, never Supervisor credentials."""
from contextlib import closing, contextmanager
import array
import hashlib
import os
import socket
from .backup import SupervisorBackupClient, SupervisorBackupError
from .file_bundle_review import canonical, exact
from .file_candidate_review import CandidateError
from .scoped_file_revision import need

def serve(pipe, request, api, send):
    need(api is not None and exact(request, ("backup","args")), "BACKUP_ARGUMENT_INVALID")
    operation, args = request["backup"], request["args"]
    if operation == "list" and exact(args, ()):
        result = api.list_backups()
    elif operation == "create" and exact(args, ("name","password")):
        need(all(isinstance(v,str) for v in args.values()), "BACKUP_ARGUMENT_INVALID")
        result = api.create_full_backup(args["name"], args["password"])
    elif operation=="evidence" and exact(args,("slug",)):
        slug=args["slug"]
        SupervisorBackupClient._validate_slug(slug)
        raw=api.get_backup_evidence_metadata(slug)
        need(isinstance(raw,dict),"BACKUP_METADATA_UNPROVEN")
        fields=("slug","type","protected","homeassistant_exclude_database","date","homeassistant","size_bytes","compressed")
        result={key:raw[key] for key in fields if key in raw}
        if "content" in raw:
            content=raw["content"]
            result["content"]={"homeassistant":content.get("homeassistant")} if isinstance(content,dict) else None
        for key in ("location","location_attributes"):
            if key in raw:result[key]=hashlib.sha256(canonical(raw[key])).hexdigest()
    elif (operation in ("info","digest") and exact(args,("slug",))) or (operation=="download" and exact(args,("slug","timeout"))):
        slug = args["slug"]
        SupervisorBackupClient._validate_slug(slug)
        if operation == "download":
            timeout=args["timeout"]
            need(type(timeout) is int and 1<=timeout<=1800,"BACKUP_ARGUMENT_INVALID")
            with closing(api.open_download(slug,timeout=timeout)) as source, _stream_pair() as streams:
                reader, writer = streams
                length = source.headers.get("Content-Length","")
                send(pipe, {"result":{"timeout":timeout,"length":length if isinstance(length,str) and length.isascii() and length.isdecimal() else ""}})
                fd = array.array("i",[reader.fileno()])
                pipe.sendmsg([b"F"], [(socket.SOL_SOCKET,socket.SCM_RIGHTS,fd)])
                reader.close()
                try:
                    with writer:
                        while chunk := source.read(128*1024):
                            writer.sendall(chunk)
                except (OSError, ValueError):
                    pass
                except Exception:
                    # Headers and a dedicated stream are already committed. Closing signals a short read.
                    pass
            return
        result = api.get_backup(slug) if operation == "info" else api.compute_download_sha256(slug)
    else:
        raise CandidateError("BACKUP_ARGUMENT_INVALID")
    send(pipe, {"result":result})

@contextmanager
def _stream_pair():
    reader, writer = socket.socketpair()
    try:
        yield reader, writer
    finally:
        reader.close()
        writer.close()

class ReaderBackups:
    def __init__(self, channel):
        self.channel = channel

    def request(self, operation, args):
        try:
            return self.channel.call({"backup":operation,"args":args}, archive=operation=="download")
        except (ValueError, OSError, CandidateError) as exc:
            raise SupervisorBackupError("SUPERVISOR_REQUEST_FAILED","Backup operation could not be confirmed.") from exc

    def list_backups(self):return self.request("list",{})
    def get_backup(self,slug):return self.request("info",{"slug":slug})
    def compute_download_sha256(self,slug):return self.request("digest",{"slug":slug})
    def create_full_backup(self,name,password):return self.request("create",{"name":name,"password":password})
    def get_backup_evidence_metadata(self,slug):return self.request("evidence",{"slug":slug})
    def open_download(self,slug,timeout=1800):return self.request("download",{"slug":slug,"timeout":timeout})

def receive_archive(pipe, result):
    size = array.array("i").itemsize
    message, controls, flags, _ = pipe.recvmsg(1, socket.CMSG_SPACE(size), socket.MSG_CMSG_CLOEXEC)
    fds = array.array("i")
    for level, kind, data in controls:
        if (level,kind)==(socket.SOL_SOCKET,socket.SCM_RIGHTS):fds.frombytes(data[:len(data)//size*size])
    try:
        need(message==b"F" and not flags & socket.MSG_CTRUNC and len(fds)==1, "BACKUP_STREAM_UNAVAILABLE")
        with socket.socket(fileno=fds.pop()) as endpoint:
            endpoint.settimeout(result["timeout"])
            stream=endpoint.makefile("rb")
        stream.headers={"Content-Length":result["length"]}
        return stream
    finally:
        for fd in fds:os.close(fd)
