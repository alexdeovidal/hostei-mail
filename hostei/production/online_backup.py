#!/usr/bin/env python3
"""Scoped, fail-closed online backup candidate. Default dry-run, no network.
Run only after operator-approved configuration and integrated recovery test."""
import argparse
import base64
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import time
import uuid

MOTOR_ID="sha256:00e545de8dc8a518a3985a3f4b2217ebfef74e2778de5e6c0a29aadb44ea1aae"
WEB_ID="sha256:5494c2f1266c4a3ca07612f9dbc0ff3e2e043c534598e24581c6e05ddbb3a81c"
SAFE=re.compile(r"[A-Za-z0-9._-]+")
HEX=re.compile(r"[a-f0-9]{64}")
STAMP=re.compile(r"backup-\d{8}T\d{6}Z(?:-\d+)?")
ACTIVE_PREFIX="production/"

class GateError(RuntimeError):
    pass

def need(ok,reason):
    if not ok: raise GateError(reason)

def now():
    return dt.datetime.now(dt.timezone.utc)

def iso(t):
    return t.isoformat().replace("+00:00","Z")

def private_file(path,fixture=False,owner=None):
    p=Path(path)
    st=p.lstat()
    expected=os.getuid() if owner is None else owner
    need(stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode),"not_private_regular_file")
    need(st.st_uid==expected and st.st_mode&0o077==0,"private_file_permissions")
    return p

def private_dir(path):
    p=Path(path)
    st=p.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and st.st_mode&0o077==0,"scratch_dir_permissions")
    return p

def load_json(path):
    return json.loads(Path(path).read_text())

def endpoint(region,fixture=False):
    if fixture:
        need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted","fixture_runner_required")
        return "http://127.0.0.1:5000"
    need(re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)+",region) is not None,"invalid_b2_region")
    return f"https://s3.{region}.backblazeb2.com"

def cert_fingerprint(path):
    # Certificate public material only. OpenSSL output remains private.
    der=subprocess.check_output(["openssl","x509","-in",path,"-outform","DER"],stderr=subprocess.DEVNULL,timeout=15)
    return hashlib.sha256(der).hexdigest()

def verify_cert(path,fingerprint):
    need(HEX.fullmatch(fingerprint or "") is not None,"certificate_fingerprint_missing")
    need(cert_fingerprint(path)==fingerprint,"certificate_fingerprint_mismatch")
    r=subprocess.run(["openssl","x509","-in",path,"-checkend","86400","-noout"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)
    need(r.returncode==0,"certificate_expiring")

def validate(c,fixture=False):
    need(c["active"]["prefix"]==ACTIVE_PREFIX,"active_prefix_must_be_production")
    need(c["active"]["bucket"]!=c["backup"]["bucket"],"backup_bucket_must_be_separate")
    for section in ("active","backup"):
        s=c[section]
        endpoint(s["region"],fixture)
        need(re.fullmatch(r"[a-z0-9-]{6,63}",s["bucket"]) is not None,"invalid_bucket")
        private_file(s["credentials_file"])
    need(re.fullmatch(r"checkpoints/[A-Za-z0-9_-]{6,64}/",c["backup"]["prefix"]) is not None,"backup_prefix_invalid")
    need(c["retention"]["mode"] in ("COMPLIANCE","GOVERNANCE"),"retention_mode_required")
    need(isinstance(c["retention"]["days"],int) and 1<=c["retention"]["days"]<=3650,"retention_explicit")
    need(c["image_ids"]=={"motor":MOTOR_ID,"webmail":WEB_ID},"unapproved_image_ids")
    need(isinstance(c["inventory_limit"],int) and 1<=c["inventory_limit"]<=10000000,"inventory_limit_required")
    need(isinstance(c["max_object_bytes"],int) and 1<=c["max_object_bytes"]<=5*1024**3,"object_size_limit")
    need(isinstance(c["timeout_seconds"],int) and 10<=c["timeout_seconds"]<=86400,"timeout_required")
    need(isinstance(c["min_free_bytes"],int) and c["min_free_bytes"]>0,"disk_reserve_required")
    if not fixture:
        schedule=c.get("native_schedule",{})
        need(schedule.get("@type")=="Daily" and type(schedule.get("hour")) is int and 0<=schedule["hour"]<24 and type(schedule.get("minute")) is int and 0<=schedule["minute"]<60,"daily_native_schedule_required")
        lead=c.get("checkpoint_start_lead_seconds")
        need(type(lead) is int and 30<=lead<=900 and c["timeout_seconds"]>lead+30,"checkpoint_window_required")
    need(c["native_mount"]=="/backup","native_mount_mismatch")
    need(c["blob_key_mount"]=="/run/secrets/hostei-blob.key" and c["backup_key_mount"]=="/run/secrets/hostei-backup.key","mount_mismatch")
    need(Path(c["native_dir"]).is_dir(),"native_directory_missing")
    private_dir(c["scratch_dir"])
    private_file(c["cli_token_file"])
    # Runtime files are readable only by service UID 2000; root reads to
    # encapsulate them but never sends the plaintext to disk/network.
    key_owner=os.getuid() if fixture else 2000
    for name in ("backup_key_file","blob_key_file"):
        p=private_file(c[name],owner=key_owner)
        need(stat.S_IMODE(p.lstat().st_mode)==0o400,"runtime_key_mode_must_be_0400")
        key=base64.b64decode(p.read_bytes().strip(),validate=True)
        need(len(key)==32,"key_length_invalid")
    need(c["backup_key_file"]!=c["blob_key_file"],"distinct_key_files_required")
    need(base64.b64decode(Path(c["backup_key_file"]).read_bytes().strip())!=base64.b64decode(Path(c["blob_key_file"]).read_bytes().strip()),"distinct_key_material_required")
    for kind in ("metadata","blob"):
        verify_cert(c["custody"][kind+"_cert"],c["custody"][kind+"_fingerprint"])
    need(c["custody"]["metadata_fingerprint"]!=c["custody"]["blob_fingerprint"],"distinct_recipient_certificates_required")
    need(c["cli_url"]=="http://127.0.0.1:18080","admin_loopback_required")
    need(c["backup_key_id"] and c["blob_key_id"] and c["backup_key_id"]!=c["blob_key_id"],"separate_key_ids_required")
    need(shutil.disk_usage(c["scratch_dir"]).free>=c["min_free_bytes"],"scratch_disk_reserve")
    need(shutil.disk_usage(c["native_dir"]).free>=c["min_free_bytes"],"native_disk_reserve")
    # No production use until authorized operator certifies approved quiet window:
    need(c["version_retention_verified"] is True and c["no_purge_during_window_verified"] is True,"consistency_prerequisites_not_verified")
    need(c["configuration_recovery_reference"] and isinstance(c["configuration_recovery_reference"],str),"external_config_backup_reference_required")
    return c

def make_s3(config,fixture=False):
    import boto3
    from botocore.config import Config
    k=load_json(private_file(config["credentials_file"]))
    need(set(k)=={"access_key_id","secret_access_key"} and all(k.values()),"credential_file_invalid")
    return boto3.client("s3",endpoint_url=endpoint(config["region"],fixture),
                        region_name=config["region"],aws_access_key_id=k["access_key_id"],
                        aws_secret_access_key=k["secret_access_key"],
                        config=Config(s3={"addressing_style":"path"},retries={"max_attempts":2,"mode":"standard"},
                                      connect_timeout=15,read_timeout=120))

def inventory(s3,bucket,prefix,limit):
    v=s3.get_bucket_versioning(Bucket=bucket)
    need(v.get("Status")=="Enabled","source_versioning_required")
    records=[]
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket,Prefix=prefix):
        for kind in ("Versions","DeleteMarkers"):
            for obj in page.get(kind,[]):
                key,ver=obj["Key"],obj["VersionId"]
                need(key.startswith(prefix) and ver not in ("","null"),"unversioned_or_out_of_scope_object")
                records.append((kind,key,ver,bool(obj["IsLatest"]),int(obj.get("Size",0)),obj.get("ETag","")))
                need(len(records)<=limit,"inventory_limit_exceeded")
    records.sort()
    latest={r[1]:r for r in records if r[3] and r[0]=="Versions"}
    need(len(latest)==sum(1 for r in records if r[3] and r[0]=="Versions"),"ambiguous_latest_version")
    digest=hashlib.sha256(json.dumps(records,separators=(",",":")).encode()).hexdigest()
    return digest,latest

def assert_same(s3,c,before):
    current,_=inventory(s3,c["active"]["bucket"],ACTIVE_PREFIX,c["inventory_limit"])
    need(current==before,"active_inventory_changed_no_complete_marker")

def cli_env(c):
    token=private_file(c["cli_token_file"]).read_text().strip()
    need(token.startswith("API_") and len(token)>12,"restricted_cli_token_required")
    # Do not inherit auth/debug/proxy options from shell or user.
    env={k:os.environ[k] for k in ("PATH","HOME","LANG","LC_ALL") if k in os.environ}
    env.update(STALWART_URL=c["cli_url"],STALWART_TOKEN=token,STALWART_AUTH="basic",NO_COLOR="1")
    return env

def cli(c,*args):
    result=subprocess.run([c["cli_binary"],*args],env=cli_env(c),capture_output=True,text=True,timeout=45)
    need(result.returncode==0,"native_cli_failed")
    return result.stdout

def get_singleton(c,name):
    return json.loads(cli(c,"get",name,"--json"))

def verify_runtime_config(c):
    # Read-only check of exact schema and protected references; never print JSON.
    d=get_singleton(c,"DataRetention")
    need(d.get("backupTarget",{}).get("@type")=="FileSystem" and d["backupTarget"].get("path")==c["native_mount"],"native_backup_target_mismatch")
    need(d.get("backupVerify")=="full" and d.get("backupEncryptionKey")==c["backup_key_id"],"native_full_verification_or_key_missing")
    need(d.get("backupSchedule")==c["native_schedule"],"native_daily_schedule_mismatch")
    b=get_singleton(c,"BlobStore")
    need(b.get("@type")=="S3" and b.get("bucket")==c["active"]["bucket"] and b.get("keyPrefix")==ACTIVE_PREFIX,"active_blob_config_mismatch")
    need(b.get("allowInvalidCerts") is False and b.get("verifyAfterWrite") is True,"blob_tls_or_write_verify")
    need(all(b.get(x,{}).get("@type")=="EnvironmentVariable" for x in ("accessKeyId","secretKey")),"active_s3_secret_must_be_reference")
    for singleton in ("Email","FileStorage"):
        need(get_singleton(c,singleton).get("blobEncryptionKey")==c["blob_key_id"],"blob_encryption_not_enabled")
    for key_id,mount in ((c["backup_key_id"],c["backup_key_mount"]),(c["blob_key_id"],c["blob_key_mount"])):
        k=json.loads(cli(c,"get","SymmetricKey",key_id,"--json"))
        need(k.get("key",{}).get("@type")=="File" and k["key"].get("filePath")==mount,"key_must_be_file_reference")

def scheduled_due(c,t):
    """Require the wrapper to start before today's exact UTC native schedule.
    Do not accept a stale or already-completed checkpoint."""
    schedule=c["native_schedule"]
    due=t.replace(hour=schedule["hour"],minute=schedule["minute"],second=0,microsecond=0)
    delta=(due-t).total_seconds()
    need(0<delta<=c["checkpoint_start_lead_seconds"],"outside_checkpoint_prestart_window")
    return due

def new_native_checkpoint(c):
    # The native scheduler creates the checkpoint; the backup API token is
    # read-only. StoreMaintenance permission also permits purge operations,
    # so never grant it to a persistent automated credential.
    verify_runtime_config(c)
    root=Path(c["native_dir"])
    due=scheduled_due(c,now())
    old={p.parent.name for p in root.glob("backup-*/manifest.json")}
    deadline=time.monotonic()+c["timeout_seconds"]
    while time.monotonic()<deadline:
        found=[p.parent for p in root.glob("backup-*/manifest.json") if p.parent.name not in old]
        need(len(found)<=1,"ambiguous_native_checkpoint")
        if found:
            stamp=found[0].name
            need(STAMP.fullmatch(stamp) is not None,"invalid_native_checkpoint_name")
            started=dt.datetime.strptime(stamp[:23],"backup-%Y%m%dT%H%M%SZ").replace(tzinfo=dt.timezone.utc)
            need(started>=due,"checkpoint_precedes_scheduled_window")
            return found[0]
        time.sleep(2)
    raise GateError("native_manifest_timeout")

def verify_native(path):
    p=Path(path)
    need(p.is_dir() and not p.is_symlink() and STAMP.fullmatch(p.name) is not None,"invalid_native_checkpoint_name")
    manifest=p/"manifest.json"
    need(manifest.is_file() and not manifest.is_symlink(),"native_manifest_missing")
    data=load_json(manifest)
    need(data.get("version")==1 and data.get("name")==p.name and data.get("key",{}).get("fingerprint"),"native_backup_not_encrypted")
    need(isinstance(data.get("files"),list) and data["files"],"native_no_files")
    expected={"manifest.json"}
    chunks=[]
    for f in data["files"]:
        name=f["name"]
        need(SAFE.fullmatch(name) is not None and name not in (".",".."),"native_file_name_unsafe")
        need(isinstance(f["size"],int) and f["size"]>=0 and isinstance(f["chunks"],list),"native_bad_file")
        need(sum(ch["len"] for ch in f["chunks"])==f["size"],"native_plain_size_mismatch")
        for i,ch in enumerate(f["chunks"]):
            rel=f"data/{name}/{i:06d}"
            file=p/rel
            need(file.is_file() and not file.is_symlink(),"native_chunk_missing")
            need(isinstance(ch["stored"],int) and ch["stored"]>0 and file.stat().st_size==ch["stored"],"native_chunk_size_mismatch")
            need(isinstance(ch.get("hash"),str) and ch["hash"],"native_chunk_hash_missing")
            need(rel not in expected,"native_duplicate_chunk")
            expected.add(rel)
            chunks.append((rel,file))
    actual=set()
    for f in p.rglob("*"):
        need(not f.is_symlink(),"native_symlink_forbidden")
        if f.is_file(): actual.add(f.relative_to(p).as_posix())
    need(actual==expected and bool(chunks),"native_inventory_mismatch")
    # Native backupVerify=full validates decrypted chunk hashes before manifest.
    # Here verify structure/sizes, then additionally SHA-256 all stored ciphertext.
    return manifest,chunks

def sha_md5(path):
    sha=hashlib.sha256()
    md5=hashlib.md5(usedforsecurity=False)
    n=0
    with open(path,"rb") as f:
        for block in iter(lambda:f.read(1024*1024),b""):
            n+=len(block);sha.update(block);md5.update(block)
    return n,sha.hexdigest(),base64.b64encode(md5.digest()).decode()

def cms_encrypt(source,out,cert):
    # Primary has only public cert. Input may hold a symmetric key; neither
    # plaintext key nor cert private key enters backup files.
    r=subprocess.run(["openssl","cms","-encrypt","-binary","-aes-256-gcm","-outform","DER",
          "-in",str(source),"-out",str(out),"-recip",cert],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=120)
    need(r.returncode==0 and out.is_file() and out.stat().st_size>0,"cms_encryption_failed")

def put(s3,bucket,key,path,retain,mode,max_size):
    n,sha,md5=sha_md5(path)
    need(0<n<=max_size,"object_size_out_of_policy")
    with open(path,"rb") as body:
        res=s3.put_object(Bucket=bucket,Key=key,Body=body,ContentLength=n,ContentMD5=md5,
                          ObjectLockMode=mode,ObjectLockRetainUntilDate=retain)
    need(res.get("ResponseMetadata",{}).get("HTTPStatusCode")==200,"put_not_acknowledged")
    need(sha_md5(path)==(n,sha,md5),"local_ciphertext_changed_during_upload")
    need(res.get("VersionId") not in (None,"","null"),"backup_version_id_missing")
    return {"key":key,"version_id":res["VersionId"],"size":n,"sha256":sha,"retain_until":iso(retain),"mode":mode}

def stage_blob(active,c,row,dest):
    _,key,version,_,size,_=row
    need(0<size<=c["max_object_bytes"],"active_blob_size_limit")
    need(shutil.disk_usage(dest.parent).free>=size+c["min_free_bytes"],"scratch_disk_limit")
    response=active.get_object(Bucket=c["active"]["bucket"],Key=key,VersionId=version)
    need(response.get("VersionId")==version and response.get("ContentLength")==size,"pinned_source_version_mismatch")
    with contextlib.closing(response["Body"]) as body,open(dest,"xb") as out:
        for data in iter(lambda:body.read(1024*1024),b""):
            out.write(data)
    need(dest.stat().st_size==size,"source_object_truncated")

def upload_checkpoint(c,active,writer,native_trigger,fixture=False):
    """Return completion receipt only; independent recovery still must verify."""
    before,latest=inventory(active,c["active"]["bucket"],ACTIVE_PREFIX,c["inventory_limit"])
    checkpoint=native_trigger()
    manifest,chunks=verify_native(checkpoint)
    assert_same(active,c,before)
    id=now().strftime("%Y%m%dT%H%M%SZ")+"-"+uuid.uuid4().hex
    prefix=c["backup"]["prefix"]+id+"/"
    retention=(now()+dt.timedelta(days=c["retention"]["days"])).replace(microsecond=0)
    scope=c["backup"]["bucket"]
    mode=c["retention"]["mode"]
    max_size=c["max_object_bytes"]
    records=[]
    mapping={"schema":1,"checkpoint_id":id,"native_name":checkpoint.name,"configuration_recovery_reference":c["configuration_recovery_reference"],
             "native_chunks":[],"blobs":[],"image_ids":c["image_ids"],"active_inventory_sha256":before}
    with tempfile.TemporaryDirectory(prefix="checkpoint-",dir=c["scratch_dir"]) as tmp:
        work=Path(tmp)
        # Native ciphertext already encrypted with native backup key, not public cert.
        for i,(rel,file) in enumerate(chunks):
            ref=put(writer,scope,prefix+f"native/{i:08d}.chunk",file,retention,mode,max_size)
            mapping["native_chunks"].append({"path":rel,"object":ref["key"]})
            records.append(dict(ref,kind="native_chunk"))
        # Encrypted copy of native manifest, not plaintext.
        cms=work/"native-manifest.cms"
        cms_encrypt(manifest,cms,c["custody"]["metadata_cert"])
        ref=put(writer,scope,prefix+"native-manifest.cms",cms,retention,mode,max_size)
        records.append(dict(ref,kind="native_manifest"))
        mapping["native_manifest"]=ref["key"]
        for i,row in enumerate(latest.values()):
            staged=work/"opaque.bin"
            stage_blob(active,c,row,staged)
            ref=put(writer,scope,prefix+f"opaque/{i:08d}.blob",staged,retention,mode,max_size)
            records.append(dict(ref,kind="opaque_blob"))
            mapping["blobs"].append({"source_key":row[1],"source_version":row[2],"object":ref["key"]})
            staged.unlink()
        assert_same(active,c,before)
        # Separate capsules: backup key to metadata custody, blob key to blob custody.
        for kind,key_path,cert in (("backup_key",c["backup_key_file"],c["custody"]["metadata_cert"]),
                                   ("blob_key",c["blob_key_file"],c["custody"]["blob_cert"])):
            sealed=work/(kind+".cms")
            cms_encrypt(Path(key_path),sealed,cert)
            ref=put(writer,scope,prefix+kind+".cms",sealed,retention,mode,max_size)
            records.append(dict(ref,kind=kind))
        map_file=work/"mapping.json"
        map_file.write_text(json.dumps(mapping,separators=(",",":")))
        sealed=work/"mapping.cms"
        cms_encrypt(map_file,sealed,c["custody"]["metadata_cert"])
        map_file.unlink()
        ref=put(writer,scope,prefix+"mapping.cms",sealed,retention,mode,max_size)
        records.append(dict(ref,kind="encrypted_mapping"))
        # Check again after all copies/capsules. No COMPLETE on changes.
        assert_same(active,c,before)
        complete={"schema":1,"checkpoint_id":id,"status":"UPLOADED_UNVERIFIED","created_utc":iso(now()),
                  "image_ids":c["image_ids"],"recipient_fingerprints":{k:c["custody"][k+"_fingerprint"] for k in ("metadata","blob")},
                  "objects":records}
        f=work/"COMPLETE.json";f.write_text(json.dumps(complete,separators=(",",":")))
        receipt=put(writer,scope,prefix+"COMPLETE.json",f,retention,mode,max_size)
        # Never call DELETE, GET on writer or mutate existing checkpoint.
        return {"checkpoint_id":id,"status":"UPLOADED_UNVERIFIED","marker":receipt,"object_count":len(records)}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",required=True)
    p.add_argument("--run",action="store_true",help="Authorized operation; dry-run is default")
    args=p.parse_args()
    os.umask(0o077)
    try:
        need(os.geteuid()==0,"root_required")
        c=validate(load_json(private_file(args.config)))
        if not args.run:
            print("DRY RUN: configuration, key/cert separation and local prerequisites valid; no network, no checkpoint, no upload.")
            return
        # Docker image IDs checks must be independent of tag.
        for kind,container in (("motor",c["motor_container"]),("webmail",c["webmail_container"])):
            got=subprocess.check_output(["docker","inspect",container,"--format","{{.Image}}"],text=True,stderr=subprocess.DEVNULL).strip()
            need(got==c["image_ids"][kind],"running_image_mismatch")
        lock=Path(c["scratch_dir"])/"backup.lock"
        fd=os.open(lock,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"w") as f:
            try: fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError: raise GateError("backup_already_running")
            receipt=upload_checkpoint(c,make_s3(c["active"]),make_s3(c["backup"]),lambda:new_native_checkpoint(c))
            print(json.dumps(receipt,separators=(",",":")))
    except GateError as e:
        print("BACKUP_FAILED category="+str(e),flush=True)
        raise SystemExit(1)
    except Exception:
        # Never log exception strings that may contain endpoint/key/token/content.
        print("BACKUP_FAILED category=unclassified_runtime_error",flush=True)
        raise SystemExit(1)

if __name__=="__main__":
    main()
