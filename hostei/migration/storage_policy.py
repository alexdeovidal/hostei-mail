"""Explicit candidate activation gate for independently scoped storage admission.
No provider clients or credentials. This candidate is not deployment approval.
"""
import hashlib,json,os,stat
from autonomous_storage_guard import StorageAdmission, _private_directory, _require, _unique_pairs

def activation_requested(env):
    mode=env.get("HOSTEI_STORAGE_GUARD","false")
    lab=env.get("HOSTEI_STORAGE_GUARD_LAB","false")
    _require(mode in ("true","false") and lab in ("true","false"))
    if lab=="true":_require(env.get("HOSTEI_SYNTHETIC_FIXTURE")=="true" and mode=="false")
    enabled=mode=="true" or lab=="true"
    if enabled:_require(env.get("HOSTEI_MEMORY_GUARD")=="true" and env.get("HOSTEI_WINDOW_HEALTH")=="true")
    return enabled

def config_digest(config):
    return hashlib.sha256(json.dumps(config,sort_keys=True,separators=(",",":"),
                                     ensure_ascii=True,allow_nan=False).encode()).hexdigest()

def _readonly_directory(directory, owner_uid=0):
    d=_private_directory(directory,owner_uid)
    try:
        _require(os.fstatvfs(d).f_flag & os.ST_RDONLY)
        return d
    except BaseException:
        os.close(d)
        raise

def read_policy(directory,config):
    """Production loader: exact fixed root owner + read-only mount, no alternate path fallback."""
    d=_readonly_directory(directory)
    try:
        f=os.open("policy.json",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=d)
        try:
            s=os.fstat(f)
            _require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and
                     not s.st_mode&0o222 and 0<s.st_size<=4096)
            data=os.read(f,4097)
            t=os.fstat(f)
            _require(len(data)==s.st_size and
                     (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)==
                     (t.st_dev,t.st_ino,t.st_size,t.st_mtime_ns))
            o=json.loads(data,object_pairs_hook=_unique_pairs)
            _require(type(o) is dict and set(o)=={"windowId","deadlineNs","baseline","maxRecords","configSha256"})
            _require(type(o["deadlineNs"]) is int and o["deadlineNs"]==int(config["work_until"]*1_000_000_000))
            _require(type(o["configSha256"]) is str and o["configSha256"]==config_digest(config))
            return o
        finally:os.close(f)
    finally:os.close(d)

def activate(config, policy_directory="/run/migration-storage-policy",status_directory="/run/migration-storage"):
    """Caller must enable explicitly. Both independent directories must be root-owned
    and read-only in the actual gateway mount namespace. Fail before listening."""
    p=read_policy(policy_directory,config)
    d=_readonly_directory(status_directory)
    os.close(d)
    gate=StorageAdmission(status_directory,p["windowId"],p["deadlineNs"],p["baseline"],p["maxRecords"])
    gate.check()
    return gate
