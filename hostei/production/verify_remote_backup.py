#!/usr/bin/env python3
"""Read-only independent recovery verification. No decrypt or destructive action.
Run on separate management host, never primary. Requires expected marker receipt."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from online_backup import GateError,need,private_file,make_s3,now,MOTOR_ID

# Historical recovery is read-only. Keep every explicitly approved image
# digest required for an immutable retained checkpoint; unlike the live writer,
# recovery must not require all retained markers to use today's webmail build.
APPROVED_WEB_IDS=frozenset((
    "sha256:5494c2f1266c4a3ca07612f9dbc0ff3e2e043c534598e24581c6e05ddbb3a81c",
    "sha256:1d9ade3269726f0130c21a292f14f940daf8076a77224377809afeb9781c799f",
    "sha256:8a28de87b1104ca6f95a86f9449ac49bcd0c0c04ef6f8e59bfb047103d370843",
))

def verify_image_ids(ids):
    need(isinstance(ids,dict) and set(ids)=={"motor","webmail"} and
         ids["motor"]==MOTOR_ID and isinstance(ids["webmail"],str) and
         ids["webmail"] in APPROVED_WEB_IDS,"unapproved_checkpoint_image_ids")

def check_record(s3,bucket,r,expected_prefix,marker=False):
    need(set(("key","version_id","size","sha256","retain_until","mode"))<=set(r),"record_invalid")
    key,version=r["key"],r["version_id"]
    need(key.startswith(expected_prefix) and version not in ("","null"),"record_scope")
    need(re.fullmatch(r"[a-f0-9]{64}",r["sha256"]) is not None and isinstance(r["size"],int) and r["size"]>0,"record_hash_size")
    response=s3.get_object(Bucket=bucket,Key=key,VersionId=version)
    need(response.get("VersionId")==version and response.get("ContentLength")==r["size"],"remote_version_or_size")
    sha=hashlib.sha256(); size=0; data=[] if marker else None
    body=response["Body"]
    try:
        for block in iter(lambda:body.read(1024*1024),b""):
            size+=len(block);sha.update(block)
            if marker:
                need(size<=64*1024**2,"marker_size_limit")
                data.append(block)
    finally:
        body.close()
    need(size==r["size"] and sha.hexdigest()==r["sha256"],"remote_ciphertext_hash_mismatch")
    import datetime as dt
    # Version-pinned GET returns ObjectLock headers on B2 with read retention capability.
    # If absent, try explicit version-pinned HEAD, then GET retention; any missing
    # or erroneous retention proof fails closed (not an assumed lock).
    mode=response.get("ObjectLockMode")
    actual=response.get("ObjectLockRetainUntilDate")
    if not mode or not actual:
        headers=s3.head_object(Bucket=bucket,Key=key,VersionId=version)
        mode,actual=headers.get("ObjectLockMode"),headers.get("ObjectLockRetainUntilDate")
    if not mode or not actual:
        retention=s3.get_object_retention(Bucket=bucket,Key=key,VersionId=version)["Retention"]
        mode,actual=retention.get("Mode"),retention.get("RetainUntilDate")
    expected=dt.datetime.fromisoformat(r["retain_until"].replace("Z","+00:00"))
    # S3 providers may truncate subsecond precision; expected is seconds UTC.
    need(mode==r["mode"] and actual is not None and actual>=expected and actual>now(),"remote_retention_missing_or_short")
    return b"".join(data) if marker else None

def verify(s3,bucket,prefix,receipt):
    need(re.fullmatch(r"checkpoints/[A-Za-z0-9_-]{6,64}/",prefix) is not None,"recovery_prefix_invalid")
    ident=receipt["checkpoint_id"]
    need(re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[a-f0-9]{32}",ident) is not None,"checkpoint_id_invalid")
    expected_prefix=prefix+ident+"/"
    marker=receipt["marker"]
    need(marker["key"]==expected_prefix+"COMPLETE.json","wrong_completion_marker")
    raw=check_record(s3,bucket,marker,expected_prefix,True)
    complete=json.loads(raw)
    need(complete["schema"]==1 and complete["checkpoint_id"]==ident and complete["status"]=="UPLOADED_UNVERIFIED","completion_marker_invalid")
    verify_image_ids(complete.get("image_ids"))
    objs=complete["objects"]
    need(len(objs)==receipt["object_count"] and len(objs)>0,"object_count_mismatch")
    need(len({(x["key"],x["version_id"]) for x in objs})==len(objs),"duplicate_reference")
    from collections import Counter
    kinds=Counter(r["kind"] for r in objs)
    need(all(kinds[k]==1 for k in ("native_manifest","backup_key","blob_key","encrypted_mapping")) and kinds["native_chunk"]>0,"required_objects_missing")
    need(set(kinds)<={"native_manifest","backup_key","blob_key","encrypted_mapping","native_chunk","opaque_blob"},"unexpected_object_type")
    for r in objs:
        check_record(s3,bucket,r,expected_prefix)
    return {"checkpoint_id":ident,"status":"REMOTE_BYTES_AND_RETENTION_VERIFIED_PENDING_CUSTODY",
            "verified_object_count":len(objs)+1}
    # Separate custodian decrypts capsules/mapping and proves actual restore.

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",required=True)
    p.add_argument("--receipt",required=True)
    a=p.parse_args()
    os.umask(0o077)
    try:
        need(os.geteuid()==0,"management_root_required")
        c=json.loads(private_file(a.config).read_text())
        receipt=json.loads(private_file(a.receipt).read_text())
        # Config on management only: no active credentials, no writer credential.
        need(set(c)=={"bucket","region","prefix","credentials_file"},"recovery_config_scope")
        result=verify(make_s3(c),c["bucket"],c["prefix"],receipt)
        print(json.dumps(result,separators=(",",":")))
    except GateError as e:
        print("RECOVERY_VERIFICATION_FAILED category="+str(e));sys.exit(1)
    except Exception:
        print("RECOVERY_VERIFICATION_FAILED category=unclassified_runtime_error");sys.exit(1)

if __name__=="__main__":
    main()
