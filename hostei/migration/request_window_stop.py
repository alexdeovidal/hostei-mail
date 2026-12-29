"""Operator boundary-stop marker writer, no network or server changes.
Invoke only on the already reviewed source config and exact active window.
It never signals a process, changes a receipt or interrupts in-flight APPEND.
"""
import json,os,pathlib,stat,sys,tempfile
from envelope_job import private_read
from source_stream_contract import require
from window_root_adapter import stop_marker

def request_stop(config_path):
    p=pathlib.Path(config_path)
    require(p.is_absolute() and p.resolve()==p,"protected config path")
    cfg=json.loads(private_read(str(p),65536))
    require(type(cfg.get("windowId"))==str and len(cfg["windowId"])>=16 and type(cfg.get("rollbackArmedEvidence"))==str,"window identity")
    parent=pathlib.Path(cfg["rollbackArmedEvidence"]).parent
    require(parent.is_absolute() and parent.resolve()==parent,"stop directory")
    s=parent.stat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077,"private stop directory")
    marker=parent/"window-stop.json"
    if stop_marker(cfg):return False
    body=json.dumps({"windowId":cfg["windowId"],"stopRequested":True},separators=(",",":")).encode()
    fd,tmp=tempfile.mkstemp(prefix=".window-stop-",dir=str(parent))
    try:
        with os.fdopen(fd,"wb") as f:
            os.fchmod(f.fileno(),0o600);f.write(body);f.flush();os.fsync(f.fileno())
        try:
            os.link(tmp,str(marker),follow_symlinks=False)
            dfd=os.open(str(parent),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:os.fsync(dfd)
            finally:os.close(dfd)
        except FileExistsError:
            require(stop_marker(cfg),"concurrent marker invalid")
            return False
        require(stop_marker(cfg),"marker readback failed")
        return True
    finally:os.unlink(tmp)
if __name__=="__main__":
    try:
        require(os.geteuid()==0 and len(sys.argv)==2,"root-only approved operator")
        print("STOP_MARKER_CREATED" if request_stop(sys.argv[1]) else "STOP_MARKER_ALREADY_REQUESTED")
    except BaseException:
        print("STOP_MARKER_REJECTED");sys.exit(1)
