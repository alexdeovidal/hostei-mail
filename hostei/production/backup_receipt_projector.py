"""Project only aggregate backup state from independently signed evidence.
No B2 data access or credentials; no key/URI/version IDs in public projection.
RSA SHA256 signatures are supplied by separate custody verifiers, not created here.
"""
import hashlib
import subprocess
import tempfile
from pathlib import Path
from datetime import datetime,timezone,timedelta
from backup_schema2_prototype import validate_receipt,canon,MOTOR_ID,WEB_ID

UTC=timezone.utc
class ProjectionGate(Exception):pass

def need(ok,code):
    if not ok:raise ProjectionGate(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def verify(doc,signature,public_key,pinned_sha):
    need(isinstance(public_key,bytes) and len(public_key)<=8192 and sha(public_key)==pinned_sha,"custody_key_pin")
    need(isinstance(signature,bytes) and 64<=len(signature)<=8192,"signature_encoding")
    raw=canon(doc);need(len(raw)<=65536,"evidence_limit")
    with tempfile.TemporaryDirectory() as td:
        p=Path(td);(p/"public.pem").write_bytes(public_key);(p/"signature.bin").write_bytes(signature)
        r=subprocess.run(["openssl","dgst","-sha256","-verify",str(p/"public.pem"),"-signature",str(p/"signature.bin")],
                         input=raw,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5)
        need(r.returncode==0,"evidence_signature")
def dt(v):
    try:t=datetime.fromisoformat(v)
    except:raise ProjectionGate("timestamp") from None
    need(t.tzinfo is not None,"timezone");return t.astimezone(UTC)
def exact(v,fields):need(isinstance(v,dict) and set(v)==set(fields),"evidence_fields")
def projection(installation,tenant,receipt,closure,closure_signature,closure_pub,closure_pin,
               restore=None,restore_signature=None,restore_pub=None,restore_pin=None,when=None):
    when=when or datetime.now(UTC)
    validate_receipt(receipt,installation)
    checkpoint=datetime.strptime(receipt["checkpoint"].split("-")[0],"%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
    horizon=dt(receipt["horizon"]);need(checkpoint<=when and horizon>=checkpoint+timedelta(days=30),"retention_horizon")
    digest=sha(canon(receipt))
    exact(closure,("installation","tenant","receipt_sha256","snapshot_sha256","records","status","observed"))
    verify(closure,closure_signature,closure_pub,closure_pin)
    need((closure["installation"],closure["tenant"],closure["receipt_sha256"],closure["snapshot_sha256"])
         ==(installation,tenant,digest,receipt["snapshot_sha256"]),"closure_scope")
    need(closure["status"]=="REMOTE_CLOSURE_VERIFIED_PENDING_NATIVE_RESTORE" and type(closure["records"]) is int
         and 0<closure["records"]<=10**6,"closure_status")
    observed=dt(closure["observed"]);need(checkpoint<=observed<=when and observed<=horizon,"closure_time")
    result=dict(status=closure["status"],receipt_sha256=digest,checkpoint_utc=checkpoint.isoformat(),
        retention_until_utc=horizon.isoformat(),restore_status="NOT_TESTED",restore_evidence_sha256=None,restore_utc=None)
    if restore is not None:
        exact(restore,("installation","tenant","receipt_sha256","snapshot_sha256","status","observed","images","checks"))
        need(restore_pub!=closure_pub and restore_pin!=closure_pin,"independent_restore_key_required")
        verify(restore,restore_signature,restore_pub,restore_pin)
        need((restore["installation"],restore["tenant"],restore["receipt_sha256"],restore["snapshot_sha256"])
             ==(installation,tenant,digest,receipt["snapshot_sha256"]),"restore_scope")
        need(restore["status"]=="NATIVE_RESTORE_VERIFIED" and restore["images"]=={"motor":MOTOR_ID,"webmail":WEB_ID},
             "restore_runtime_pin")
        expected={"fresh_storage","native_chunks","opaque_blobs","mime","folders","flags","dates","smtp_delivery",
                  "post_point_exclusion","collaboration","source_untouched"}
        need(restore["checks"]=={k:True for k in expected},"restore_incomplete")
        at=dt(restore["observed"]);need(observed<=at<=when and at<=horizon,"restore_time")
        result.update(status="FULL_RESTORE_VERIFIED",restore_status="VERIFIED",
                      restore_evidence_sha256=sha(canon(restore)),restore_utc=at.isoformat())
    return result
