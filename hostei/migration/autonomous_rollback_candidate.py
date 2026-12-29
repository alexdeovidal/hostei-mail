"""Local exact rollback callback candidate, no registration or live commands.
An approved root-only driver constructs one private plan per window. The two
pinned scripts must be independently reviewed: rollback removes only that
window's accessories, verifier performs independent readback. Existing timer
must stay armed until independent proof; callback failure never grants access.
"""
import hashlib,json,os,pathlib,stat,subprocess,re,time,tempfile,selectors
from envelope_job import private_read
from source_stream_contract import require

def pinned_script(path,want):
    p=pathlib.Path(path);require(p.is_absolute() and p.resolve()==p and re.fullmatch(r"[0-9a-f]{64}",want),"script pin")
    d=p.parent.stat();require(stat.S_ISDIR(d.st_mode) and d.st_uid==os.geteuid() and not d.st_mode&0o077,"private script directory")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        s=os.fstat(fd);require(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077 and s.st_mode&0o100 and 0<s.st_size<=1024*1024,"script permission")
        raw=os.read(fd,s.st_size+1);s2=os.fstat(fd);require(len(raw)==s.st_size and (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)==(s2.st_dev,s2.st_ino,s2.st_size,s2.st_mtime_ns) and hashlib.sha256(raw).hexdigest()==want,"script changed")
        return str(p)
    finally:os.close(fd)

def atomic_evidence(path,obj):
    p=pathlib.Path(path);require(p.is_absolute() and p.parent.resolve()==p.parent,"private evidence path")
    s=p.parent.stat();require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077,"private evidence directory")
    raw=json.dumps(obj,sort_keys=True,separators=(",",":")).encode();require(len(raw)<=8192,"evidence size")
    fd,tmp=tempfile.mkstemp(dir=str(p.parent),prefix=".rollback-")
    try:
        with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
        os.replace(tmp,p);d=os.open(p.parent,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
        try:os.fsync(d)
        finally:os.close(d)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

def verify_bounded(path,env,timeout=45):
    proc=subprocess.Popen([path],env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    deadline=time.monotonic()+timeout;out=bytearray()
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout,selectors.EVENT_READ)
            while True:
                left=deadline-time.monotonic();require(left>0 and bool(sel.select(left)),"verification timeout")
                b=os.read(proc.stdout.fileno(),min(4096,8193-len(out)))
                if not b:break
                out.extend(b);require(len(out)<=8192,"verification output limit")
        require(proc.wait(timeout=max(0.1,deadline-time.monotonic()))==0,"verification failed")
        return bytes(out)
    finally:
        if proc.poll() is None:proc.kill();proc.wait()
        proc.stdout.close()

def execute(plan_path,approved_window):
    """Idempotent only for revoked accessory scopes; failures preserved.
    The independent second timer may repeat this cleanup, never APPEND.
    """
    p=json.loads(private_read(plan_path,8192));require(set(p)=={"windowId","rollbackPath","rollbackSha256","verifyPath","verifySha256","evidencePath","manifestHash","maxMessages","workUntil","drainUntil","expires"} and p["windowId"]==approved_window and re.fullmatch(r"[A-Za-z0-9_-]{16,128}",approved_window),"approved scope")
    require(re.fullmatch(r"[0-9a-f]{64}",p["manifestHash"]) and type(p["maxMessages"])==int and 0<p["maxMessages"]<=10000,"manifest cap")
    require(all(type(p[x])==int for x in ("workUntil","drainUntil","expires")) and p["workUntil"]<p["drainUntil"]<p["expires"] and p["drainUntil"]-p["workUntil"]<=900 and p["expires"]-p["drainUntil"]<=1800,"deadline policy")
    # No early cleanup merely from idle or count: this conservative path
    # runs at work+drain. If boot-triggered cleanup is necessary before the
    # deadline, that separately tested exact boot guard is still required.
    require(time.time()>=p["drainUntil"],"rollback too early")
    rollback=pinned_script(p["rollbackPath"],p["rollbackSha256"]);verify=pinned_script(p["verifyPath"],p["verifySha256"]);require(rollback!=verify,"independent verifier")
    # Clean environment, no inherited secrets or command args, stderr hidden.
    env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C"}
    try:
        q=subprocess.run([rollback],env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=120,check=False)
        require(q.returncode==0,"rollback failed")
        pinned_script(p["verifyPath"],p["verifySha256"])
        e=json.loads(verify_bounded(verify,env));require(type(e)==dict and set(e)=={"window","keys_revoked","gateway_absent","port_closed","rules_removed","motor_unchanged","pending","verified","manifest_hash"} and e["window"]==approved_window and e["manifest_hash"]==p["manifestHash"],"readback scope")
        require(all(e[x] is True for x in ("keys_revoked","gateway_absent","port_closed","rules_removed","motor_unchanged")) and type(e["pending"])==type(e["verified"])==int and 0<=e["pending"] and 0<=e["verified"] and e["pending"]+e["verified"]<=p["maxMessages"],"unconfirmed rollback")
        atomic_evidence(p["evidencePath"],e);return True
    except Exception:
        # Never manufacture evidence, never disable independent fallback timer.
        return False
