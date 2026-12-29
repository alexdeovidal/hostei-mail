#!/usr/bin/env python3
"""HBox-only online local-state backup. No production changes; dry-run default."""
import argparse
import base64
import contextlib
import datetime as dt
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tarfile
import tempfile
import time
import uuid

VOLUME = "/var/lib/docker/volumes/hboxai-webmail_hboxai-webmail-data/_data"
IMAGE = "sha256:e5a95bc7e714d9b7e22ebc5cf58e371eb4c80244115fb7574079fc7b84162413"
CONTAINER = "hboxai-webmail-webmail-1"
PREFIX = "checkpoints/hostei-pilot-20261229/hboxai-state/"
BUCKET = "hostei-mail-backup-20261228-3883897"
REGION = "eu-central-003"
MAX_BYTES = 128 * 1024 * 1024
MAX_FILES = 12000
MAX_DEPTH = 24
MAX_SECONDS = 90
SEG = re.compile(r"^(?!\.{1,2}$)[A-Za-z0-9._@+~-]{1,200}$")
HEX = re.compile(r"^[a-f0-9]{64}$")
DAY = re.compile(r"^\d{4}-\d{2}-\d{2}$")

class Gate(RuntimeError):
    pass
class Changed(Gate):
    pass
def require(ok, reason):
    if not ok:
        raise Gate(reason)
def sha(b):
    return hashlib.sha256(b).hexdigest()
def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def stamp(st):
    return (st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
def same(x,y):
    if stamp(x)!=stamp(y):
        raise Changed("state_changed_during_scan")
def safe_path(name):
    p=PurePosixPath(name)
    require(not p.is_absolute() and str(p)==name and len(p.parts)<=MAX_DEPTH and all(SEG.fullmatch(x) for x in p.parts),"unsafe_path")
    return p
def check_time(deadline):
    if time.monotonic()>deadline:
        raise Gate("snapshot_deadline")
def transient(name):
    return name.endswith(".tmp") or name.endswith(".write-lock")
def scan(root, deadline, max_bytes=MAX_BYTES, max_files=MAX_FILES, *, hook=None):
    """One bounded scan via O_NOFOLLOW dirfds; any concurrent mutation retries.
    Do not read lock/temp contents. All durable regular files are captured; names
    and metadata only exist inside the encrypted archive. No filesystem writes.
    """
    entries={}
    total=0
    visited=0
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
    rootfd=os.open(root,flags)
    rootstat=os.fstat(rootfd)
    def walk(fd,prefix,depth):
        nonlocal total,visited
        check_time(deadline)
        require(depth<=MAX_DEPTH,"depth_limit")
        before=os.fstat(fd)
        require(before.st_dev==rootstat.st_dev,"cross_mount")
        # Record directory metadata (also detects lock/temp rename activity).
        if prefix:
            entries[prefix]={"kind":"dir","stamp":stamp(before),"data":b""}
        names=sorted(os.listdir(fd))
        require(len(names)<=max_files,"directory_entry_limit")
        for name in names:
            check_time(deadline); visited+=1
            require(visited<=max_files,"file_count_limit")
            require(SEG.fullmatch(name),"unsafe_name")
            rel=f"{prefix}/{name}" if prefix else name
            safe_path(rel)
            try:
                st=os.stat(name,dir_fd=fd,follow_symlinks=False)
                require(st.st_dev==rootstat.st_dev,"cross_mount")
                require(not stat.S_ISLNK(st.st_mode),"symlink_refused")
                if transient(name):
                    require(stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode),"transient_special_file")
                    continue
                require(st.st_mode&0o7000==0,"special_mode")
                if stat.S_ISDIR(st.st_mode):
                    child=os.open(name,flags,dir_fd=fd)
                    try:
                        same(st,os.fstat(child)); walk(child,rel,depth+1); same(st,os.fstat(child))
                    finally:
                        os.close(child)
                elif stat.S_ISREG(st.st_mode):
                    require(st.st_nlink==1,"hardlink_refused")
                    require(0<=st.st_size<=max_bytes-total,"byte_limit")
                    f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
                    try:
                        fst=os.fstat(f); same(st,fst); require(stat.S_ISREG(fst.st_mode),"not_regular")
                        chunks=[]; remaining=st.st_size
                        while remaining:
                            check_time(deadline)
                            part=os.read(f,min(remaining,1024*1024))
                            if not part: raise Changed("short_read")
                            chunks.append(part); remaining-=len(part)
                        if os.read(f,1): raise Changed("file_grew")
                        same(st,os.fstat(f)); data=b"".join(chunks)
                    finally:
                        os.close(f)
                    same(st,os.stat(name,dir_fd=fd,follow_symlinks=False))
                    total+=len(data); entries[rel]={"kind":"file","stamp":stamp(st),"data":data}
                else:
                    raise Gate("special_file_refused")
                if hook: hook(rel)
            except (FileNotFoundError,NotADirectoryError):
                raise Changed("path_changed") from None
        same(before,os.fstat(fd))
    try:
        walk(rootfd,"",0)
        same(rootstat,os.fstat(rootfd))
        same(rootstat,os.stat(root,follow_symlinks=False))
        # Root metadata included; no user data or names emitted.
        return {"root":stamp(rootstat),"entries":entries,"bytes":total}
    finally:
        os.close(rootfd)
def capture(root, *, seconds=MAX_SECONDS, max_bytes=MAX_BYTES, max_files=MAX_FILES, attempts=4, between=None):
    require(0<seconds<=MAX_SECONDS and 0<max_bytes<=MAX_BYTES and 0<max_files<=MAX_FILES and 1<=attempts<=8,"limits")
    deadline=time.monotonic()+seconds
    for n in range(attempts):
        try:
            first=scan(root,deadline,max_bytes,max_files)
            if between: between(n)
            second=scan(root,deadline,max_bytes,max_files)
            if first!=second: raise Changed("two_scans_differ")
            require(len(first["entries"])>0,"empty_volume_refused")
            return first
        except Changed:
            check_time(deadline)
            if n+1<attempts: time.sleep(min(.05*(2**n),.4))
    raise Gate("no_stable_two_scan_snapshot")

def archive(snapshot):
    """No customer names in outer object keys/marker. Tar file entries 0600,
    original path/mode/owner/timestamps and SHA kept in encrypted manifest.
    """
    manifest={"schema":1,"image":IMAGE,"root":list(snapshot["root"]),"entries":[]}
    out=io.BytesIO()
    with tarfile.open(fileobj=out,mode="w:gz") as tar:
        for rel,item in sorted(snapshot["entries"].items()):
            safe_path(rel); data=item["data"]
            manifest["entries"].append({"path":rel,"kind":item["kind"],"stamp":list(item["stamp"]),"size":len(data),"sha256":sha(data)})
            if item["kind"]=="file":
                info=tarfile.TarInfo("state/"+rel); info.mode=0o600; info.size=len(data); tar.addfile(info,io.BytesIO(data))
        raw=canonical(manifest); i=tarfile.TarInfo("manifest.json");i.mode=0o600;i.size=len(raw);tar.addfile(i,io.BytesIO(raw))
    result=out.getvalue()
    require(0<len(result)<=MAX_BYTES+16*1024*1024,"archive_limit")
    return result

def validate_archive(raw, *, max_bytes=MAX_BYTES,max_files=MAX_FILES):
    """Validate fully in memory before creating any restore file."""
    require(0<len(raw)<=max_bytes+16*1024*1024,"archive_size")
    payload={}; manifest=None; total=0; count=0
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:gz") as t:
        for f in t:
            count+=1
            require(count<=max_files+1 and f.isfile() and f.mode==0o600 and f.uid==0 and f.gid==0,"archive_entry")
            require(0<=f.size<=max_bytes+16*1024*1024,"entry_limit")
            if f.name=="manifest.json":
                require(manifest is None and f.size<=16*1024*1024,"manifest_duplicate_or_size")
                manifest=json.load(t.extractfile(f))
            else:
                require(f.name.startswith("state/"),"archive_prefix")
                rel=f.name[len("state/"):];safe_path(rel)
                require(rel not in payload and f.size<=max_bytes-total,"payload_limit")
                b=t.extractfile(f).read(f.size+1); require(len(b)==f.size,"entry_truncated")
                total+=len(b);payload[rel]=b
    require(isinstance(manifest,dict) and set(manifest)=={"schema","image","root","entries"} and manifest["schema"]==1 and manifest["image"]==IMAGE,"manifest_schema_or_image")
    require(isinstance(manifest["entries"],list) and 0<len(manifest["entries"])<=max_files,"manifest_count")
    result={}
    def meta(st,kind):
        require(isinstance(st,list) and len(st)==8 and all(type(x) is int for x in st),"stamp_schema")
        require(st[2]&0o7000==0 and (stat.S_ISDIR(st[2]) if kind=="dir" else stat.S_ISREG(st[2])),"stamp_kind")
        require(st[3] in (0,1001,os.getuid()) and st[4] in (0,os.getgid()),"owner_not_expected")
    meta(manifest["root"],"dir")
    for e in manifest["entries"]:
        require(isinstance(e,dict) and set(e)=={"path","kind","stamp","size","sha256"},"entry_schema")
        rel=e["path"]; safe_path(rel); kind=e["kind"]
        require(rel not in result and kind in ("file","dir") and not any(transient(x) for x in PurePosixPath(rel).parts),"manifest_path")
        meta(e["stamp"],kind)
        b=payload.pop(rel,None) if kind=="file" else b""
        require(b is not None and len(b)==e["size"] and sha(b)==e["sha256"] and (kind=="dir" or len(b)==e["stamp"][5]),"manifest_payload")
        result[rel]={"data":b,"kind":kind,"stamp":e["stamp"]}
    require(not payload,"extra_payload")
    for rel in result:
        parent=str(PurePosixPath(rel).parent)
        if parent!=".":require(parent in result and result[parent]["kind"]=="dir","missing_parent")
    return manifest,result

def restore_fixture(raw,dest):
    """Restore ONLY a fresh isolated directory; never a live Docker volume.
    Permissions conservative; metadata remains recoverable via manifest.
    """
    manifest,items=validate_archive(raw)
    dest=Path(dest)
    require(not dest.exists() and not dest.is_symlink() and dest.parent.is_dir(),"restore_destination_exists")
    require(not str(dest.resolve()).startswith("/var/lib/docker/volumes/"),"live_restore_forbidden")
    dest.mkdir(mode=0o700)
    for rel,e in sorted(items.items(),key=lambda x:(len(PurePosixPath(x[0]).parts),x[0])):
        path=dest/rel
        if e["kind"]=="dir":path.mkdir(mode=0o700)
        else:
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,"wb") as f:f.write(e["data"]);f.flush();os.fsync(f.fileno())
        os.utime(path,ns=(e["stamp"][6],e["stamp"][6]),follow_symlinks=False)
    return len(items)
def cert_fingerprint(cert):
    r=subprocess.run(["openssl","x509","-in",str(cert),"-outform","DER"],capture_output=True,timeout=10)
    require(r.returncode==0,"certificate_parse")
    return sha(r.stdout)
def encrypt(raw,cert,fingerprint):
    require(HEX.fullmatch(fingerprint or "") is not None and cert_fingerprint(cert)==fingerprint,"custody_cert_mismatch")
    r=subprocess.run(["openssl","x509","-in",str(cert),"-checkend","86400","-noout"],capture_output=True,timeout=10)
    require(r.returncode==0,"custody_cert_expiring")
    r=subprocess.run(["openssl","cms","-encrypt","-binary","-aes-256-gcm","-outform","DER","-recip",str(cert)],input=raw,capture_output=True,timeout=MAX_SECONDS)
    require(r.returncode==0 and 0<len(r.stdout)<=MAX_BYTES+16*1024*1024,"cms_encrypt")
    return r.stdout
def decrypt_fixture(cipher,cert,key):
    r=subprocess.run(["openssl","cms","-decrypt","-binary","-inform","DER","-recip",str(cert),"-inkey",str(key)],input=cipher,capture_output=True,timeout=MAX_SECONDS)
    require(r.returncode==0,"cms_decrypt")
    return r.stdout
def private_file(path):
    p=Path(path);st=p.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_mode&0o077==0,"private_file_required")
    require(st.st_nlink==1,"private_file_hardlink")
    return p
def private_dir(path):
    p=Path(path);st=p.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and st.st_mode&0o077==0,"private_directory_required")
    return p
def atomic_json(path,obj):
    path=Path(path); tmp=path.with_name(path.name+"."+uuid.uuid4().hex+".tmp")
    fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:f.write(canonical(obj));f.flush();os.fsync(f.fileno())
    os.replace(tmp,path)
    d=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY);os.fsync(d);os.close(d)
def iso(t):return t.isoformat()
def now():return dt.datetime.now(dt.timezone.utc)
def put_once(s3,key,body,retain):
    require(key.startswith(PREFIX),"wrong_prefix")
    r=s3.put_object(Bucket=BUCKET,Key=key,Body=body,ContentLength=len(body),ContentMD5=base64.b64encode(hashlib.md5(body,usedforsecurity=False).digest()).decode(),ObjectLockMode="COMPLIANCE",ObjectLockRetainUntilDate=retain)
    require(r.get("ResponseMetadata",{}).get("HTTPStatusCode")==200 and r.get("VersionId") not in (None,"","null"),"put_no_exact_version")
    return {"key":key,"version_id":r["VersionId"],"size":len(body),"sha256":sha(body),"mode":"COMPLIANCE","retain_until":iso(retain)}

def daily(root,journal_dir,cert,fingerprint,s3,*,when=None,capture_fn=capture,encrypt_fn=encrypt):
    """One archive + encrypted marker per UTC date, no ambiguous retries.
    Journal write-ahead: unknown upload outcome blocks retry instead of
    creating additional immutable versions. Marker last. Writer never GETs.
    """
    when=when or now(); day=when.astimezone(dt.timezone.utc).date().isoformat()
    require(DAY.fullmatch(day),"day_invalid")
    journal_dir=private_dir(journal_dir);lock=journal_dir/"daily.lock"
    fd=os.open(lock,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"r+b") as f:
        try:fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise Gate("another_run") from None
        path=journal_dir/(day+".json")
        if path.exists():
            old=json.loads(private_file(path).read_text())
            require(old.get("phase")=="complete","ambiguous_write_reconcile_independently")
            return {"status":"already_complete","day":day,"receipt":old["receipt"]}
        snap=capture_fn(root); raw=archive(snap); validate_archive(raw)
        cipher=encrypt_fn(raw,cert,fingerprint)
        retain=when.astimezone(dt.timezone.utc)+dt.timedelta(days=30)
        key=PREFIX+day+"/state.cms"; marker=PREFIX+day+"/complete.cms"
        atomic_json(path,{"phase":"upload_pending","day":day,"key":key,"sha256":sha(cipher)})
        item=put_once(s3,key,cipher,retain)
        atomic_json(path,{"phase":"archive_acknowledged","day":day,"archive":item})
        marker_body=encrypt_fn(canonical({"schema":1,"day":day,"image":IMAGE,"archive":item}),cert,fingerprint)
        atomic_json(path,{"phase":"marker_pending","day":day,"archive":item,"marker_sha256":sha(marker_body)})
        mark=put_once(s3,marker,marker_body,retain)
        receipt={"archive":item,"marker":mark}
        atomic_json(path,{"phase":"complete","day":day,"receipt":receipt})
        return {"status":"complete","day":day,"receipt":receipt}

def get_version(reader,receipt):
    require(set(receipt)=={"key","version_id","size","sha256","mode","retain_until"} and receipt["mode"]=="COMPLIANCE" and receipt["key"].startswith(PREFIX),"receipt_schema")
    require(receipt["key"].endswith(("/state.cms","/complete.cms")) and isinstance(receipt["size"],int) and 0<receipt["size"]<=MAX_BYTES+16*1024*1024 and HEX.fullmatch(receipt["sha256"]),"receipt_bounds")
    r=reader.get_object(Bucket=BUCKET,Key=receipt["key"],VersionId=receipt["version_id"])
    require(r.get("VersionId")==receipt["version_id"] and r.get("ObjectLockMode")=="COMPLIANCE" and r.get("ContentLength")==receipt["size"],"remote_metadata_mismatch")
    expected=dt.datetime.fromisoformat(receipt["retain_until"]); actual=r.get("ObjectLockRetainUntilDate")
    require(actual is not None and abs((actual-expected).total_seconds())<1,"retention_mismatch")
    data=r["Body"].read(receipt["size"]+1)
    require(len(data)==receipt["size"] and sha(data)==receipt["sha256"],"remote_ciphertext_mismatch")
    return data

def verify_restore(reader,receipt,cert,key,dest):
    require(set(receipt)=={"archive","marker"},"daily_receipt")
    marker=get_version(reader,receipt["marker"])
    obj=json.loads(decrypt_fixture(marker,cert,key))
    require(set(obj)=={"schema","day","image","archive"} and obj["schema"]==1 and obj["image"]==IMAGE and DAY.fullmatch(obj["day"]) and obj["archive"]==receipt["archive"],"marker_chain")
    require(receipt["marker"]["key"]==PREFIX+obj["day"]+"/complete.cms" and receipt["archive"]["key"]==PREFIX+obj["day"]+"/state.cms","marker_pair")
    raw=decrypt_fixture(get_version(reader,receipt["archive"]),cert,key)
    return restore_fixture(raw,dest)

def production_pin():
    require(os.geteuid()==0,"root_required")
    p=subprocess.run(["docker","inspect","--format",'{{json .Image}} {{json .State.Running}} {{json .Name}} {{json .Mounts}}',CONTAINER],capture_output=True,timeout=10)
    require(p.returncode==0,"container_missing")
    decoder=json.JSONDecoder(); fields=[]; tail=p.stdout.decode().strip()
    for _ in range(4):
        val,end=decoder.raw_decode(tail);fields.append(val);tail=tail[end:].lstrip()
    require(not tail and fields[:3]==[IMAGE,True,"/"+CONTAINER],"container_pin")
    mounts=[m for m in fields[3] if m["Destination"]=="/app/data"]
    require(len(mounts)==1 and mounts[0]["Source"]==VOLUME and mounts[0]["Type"]=="volume" and mounts[0]["Name"]=="hboxai-webmail_hboxai-webmail-data","volume_pin")
    # No raw inspect, env, file names, or credentials output.
def client(cfg):
    import boto3
    from botocore.config import Config
    require(cfg["region"]==REGION and cfg["bucket"]==BUCKET and cfg["prefix"]==PREFIX,"configuration_scope")
    key=json.loads(private_file(cfg["credentials_file"]).read_text())
    require(set(key)=={"access_key_id","secret_access_key"} and all(key.values()),"credential_format")
    return boto3.client("s3",endpoint_url="https://s3."+REGION+".backblazeb2.com",region_name=REGION,aws_access_key_id=key["access_key_id"],aws_secret_access_key=key["secret_access_key"],config=Config(s3={"addressing_style":"path"},retries={"total_max_attempts":1},connect_timeout=10,read_timeout=30))
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",required=True); p.add_argument("--run",action="store_true")
    args=p.parse_args()
    try:
        cfg=json.loads(private_file(args.config).read_text())
        require(set(cfg)=={"region","bucket","prefix","credentials_file","journal_dir","metadata_cert","metadata_fingerprint","approved_production"},"config_schema")
        require(cfg["region"]==REGION and cfg["bucket"]==BUCKET and cfg["prefix"]==PREFIX,"configuration_scope")
        private_dir(cfg["journal_dir"]);private_file(cfg["credentials_file"])
        require(cert_fingerprint(cfg["metadata_cert"])==cfg["metadata_fingerprint"],"custody_cert_mismatch")
        if not args.run: print("DRY_RUN_CONFIG_ONLY_NO_STATE_OR_NETWORK");return
        require(cfg["approved_production"] is True,"action_time_approval_required")
        production_pin()
        # No Docker writes, no motor connection, no session-key access.
        result=daily(VOLUME,cfg["journal_dir"],cfg["metadata_cert"],cfg["metadata_fingerprint"],client(cfg))
        print(result["status"],result["day"],"receipt_private")
    except Exception:
        # Do not leak file names, provider URL/errors, hashes, or credentials.
        print("HBOXAI_STATE_BACKUP_FAILED_CLOSED",flush=True);raise SystemExit(1) from None
if __name__=="__main__":main()
