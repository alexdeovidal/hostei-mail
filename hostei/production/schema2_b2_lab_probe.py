"""Tiny synthetic B2 role/retention/VersionId exercise; no auto-run, no real data.

Caller must pre-approve existing role/bucket/prefix and supply isolated clients;
never run on primary server. Unique child namespace is NOT a backup checkpoint.
No delete, list production, reset lock, retry, lifecycle or DNS calls anywhere.
"""
from datetime import datetime, timezone, timedelta
from pathlib import Path
import json
import os
import re
import stat
from botocore.exceptions import ClientError
from backup_schema2_prototype import GateError, Ref, canon, get_checked, digest_bytes, iso, utc, scope, need

MAX_BYTES=1024*1024
VERSION_SIZE=65536

def lab_prefix(installation,run_id):
    need(isinstance(run_id,str) and re.fullmatch(r"[0-9a-f]{32}",run_id),"unique_lab_id_required")
    return scope(installation)+"schema2-lab/"+run_id+"/"

def fixture_bytes(run_id,index):
    # Non-user synthetic deterministic marker and filler (not mail/secret).
    seed=("schema2-lab-v1:"+run_id+":"+str(index)).encode("ascii")
    return (seed*((VERSION_SIZE//len(seed))+1))[:VERSION_SIZE]

def _private(path):
    p=Path(path);s=p.parent.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and s.st_mode&0o077==0,
         "private_lab_directory_required")
    return p

def _append(fd,doc):
    data=canon(doc)+b"\n"
    with os.fdopen(os.dup(fd),"ab",closefd=True) as f:
        f.write(data);f.flush();os.fsync(f.fileno())

def write_probe(writer,installation,run_id,mode,days,journal,now=None):
    """On authorized expendable lab only. Persist intent before each PUT;
    never re-use run ID/journal if uncertain. No recovery credentials."""
    need(writer.prefix==scope(installation),"writer_prefix_scope")
    need(mode in ("COMPLIANCE","GOVERNANCE") and days==30,"approved_30_day_policy_required")
    prefix=lab_prefix(installation,run_id)
    horizon=iso((now or datetime.now(timezone.utc))+timedelta(days=days))
    path=_private(journal)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        _append(fd,dict(type="intent",version=1,installation=installation,run=run_id,mode=mode,horizon=horizon))
        refs=[]
        for idx,name in enumerate(("same-object.bin","same-object.bin","decoy.bin")):
            k=prefix+name;data=fixture_bytes(run_id,idx)
            _append(fd,dict(type="put-intent",index=idx,digest=digest_bytes(data)))
            ref=writer.put_lock(k,data,digest_bytes(data),mode,horizon)
            _append(fd,dict(type="observed",index=idx,ref=ref.document()))
            refs.append(ref)
        need(refs[0].version!=refs[1].version,"two_distinct_version_ids_required")
        _append(fd,dict(type="lab-receipt",count=3,total_bytes=sum(r.size for r in refs)))
    finally:
        os.close(fd)

def _load_receipt(journal,installation,run_id):
    p=_private(journal);fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        s=os.fstat(fd);need(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_mode&0o077==0
                             and s.st_size<65536,"private_lab_receipt_required")
        with os.fdopen(os.dup(fd),"rb") as f:rows=[json.loads(x) for x in f]
    finally:os.close(fd)
    need(len(rows)==8,"incomplete_or_ambiguous_lab_attempt")
    i=rows[0];need(i["type"]=="intent" and i["installation"]==installation and i["run"]==run_id,
                   "lab_receipt_scope")
    prefix=lab_prefix(installation,run_id)
    mode=i["mode"];horizon=i["horizon"]
    need(mode in ("COMPLIANCE","GOVERNANCE") and utc(horizon)>datetime.now(timezone.utc),"lab_receipt_expired")
    refs=[]
    for idx,name in enumerate(("same-object.bin","same-object.bin","decoy.bin")):
        digest=digest_bytes(fixture_bytes(run_id,idx))
        need(rows[1+idx*2]==dict(type="put-intent",index=idx,digest=digest),"lab_receipt_intent")
        o=rows[2+idx*2];need(o["type"]=="observed" and o["index"]==idx,"lab_observed_ref")
        ref=Ref.parse(o["ref"],prefix,mode,horizon,MAX_BYTES)
        need(ref.key==prefix+name and ref.size==VERSION_SIZE and ref.sha256==digest,"lab_ref_identity")
        refs.append(ref)
    need(rows[-1]==dict(type="lab-receipt",count=3,total_bytes=3*VERSION_SIZE)
         and refs[0].version!=refs[1].version,"lab_receipt_incomplete")
    return mode,horizon,refs

def verify_probe(reader,installation,run_id,journal):
    """Separate credential, process/host. Proof of locked historical version
    availability only on this lab target; NOT source lifecycle proof."""
    need(reader.prefix==scope(installation),"reader_prefix_scope")
    mode,horizon,refs=_load_receipt(journal,installation,run_id)
    for idx,ref in enumerate(refs):
        need(get_checked(reader,ref,mode,horizon,MAX_BYTES)==fixture_bytes(run_id,idx),"lab_bytes_mismatch")
    try:
        get_checked(reader,refs[0],mode,iso(utc(horizon)+timedelta(days=1)),MAX_BYTES)
    except GateError as e:
        need(str(e) in ("ref_retention","proof_retention_short"),"unexpected_short_lock_result")
    else:
        raise GateError("unexpected_lock_longer_than_approved_policy")
    # Same version ID queried against unrelated lab-only key must not resolve.
    wrong=Ref(refs[2].key,refs[0].version,refs[0].size,refs[0].sha256,mode,horizon)
    try:get_checked(reader,wrong,mode,horizon,MAX_BYTES)
    except GateError:pass
    else:raise GateError("cross_object_version_unexpectedly_resolved")
    return {"state":"LAB_PROVIDER_VERSION_LOCK_HASH_VERIFIED", "versions":3,
            "bytes":3*VERSION_SIZE,"source_no_purge_proved":False,"native_restore_proved":False}

def writer_cannot_read(writer,installation,run_id,journal):
    """Only HEAD on previously created synthetic object. Exact 403 required;
    other failures are not evidence of credential restriction."""
    mode,horizon,refs=_load_receipt(journal,installation,run_id)
    r=refs[0]
    try:writer.client.head_object(Bucket=writer.bucket,Key=r.key,VersionId=r.version)
    except ClientError as e:
        need(e.response.get("ResponseMetadata",{}).get("HTTPStatusCode")==403,"writer_denial_not_proved")
        return True
    raise GateError("writer_has_read_permission")
