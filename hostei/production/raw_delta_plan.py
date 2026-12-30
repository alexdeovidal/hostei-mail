"""Synthetic folder-partition/delta planning contract. No actual Dovecot or
live source adapter yet. Inputs are structured, pinned metadata from an
authorized future read-only adapter. No deletion, overwrite or UID inference.
"""
import base64
import hashlib
import json
import re
from raw_b2_transport import Hold,require,HEX

MIB=1024*1024
MAX_PART=128*MIB
MAX_SINGLE=256*MIB
MAX_ROWS=4096
MAX_FOLDER_ROWS=2000000
UIDMAX=4294967295


def canon(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")


def pin(x):
    return hashlib.sha256(canon(x)).hexdigest()


def b64bytes(x):
    require(isinstance(x,str) and len(x)<=16384,"metadata_encoding")
    try:b=base64.b64decode(x.encode("ascii"),validate=True)
    except Exception:raise Hold("metadata_encoding")
    require(base64.b64encode(b).decode("ascii")==x and b"\0" not in b,"metadata_encoding")
    return b


def entry(e):
    require(isinstance(e,dict) and set(e)=={"uid","maildir_key","flags","bytes","mtime_ns","device","inode","payload_sha256","state"},"entry_schema")
    uid=e["uid"]
    require(uid is None or type(uid) is int and 1<=uid<=UIDMAX,"uid")
    key=b64bytes(e["maildir_key"])
    require(bool(key) and b"/" not in key and key not in (b".",b"..") and b":2," not in key,"maildir_key")
    require(e["state"] in ("new","cur"),"maildir_state")
    require(isinstance(e["flags"],list) and len(e["flags"])<=128 and
            e["flags"]==sorted(set(e["flags"])) and
            all(isinstance(x,str) and 0<len(x)<=256 and "\0" not in x for x in e["flags"]),"flags")
    require(all(type(e[k]) is int and e[k]>=0 for k in ("bytes","mtime_ns","device","inode")),"stat")
    require(e["bytes"]>0 and (e["payload_sha256"] is None or isinstance(e["payload_sha256"],str) and HEX.fullmatch(e["payload_sha256"])),"payload")
    return e


def folder(f):
    require(isinstance(f,dict) and set(f)=={"schema","tenant","account","folder","folder_name","uidvalidity","uidnext","subscribed","special_use","keywords_sha256","metadata_sha256","entries"} and f["schema"]==1,"folder_schema")
    require(all(isinstance(f[k],str) and HEX.fullmatch(f[k]) for k in ("tenant","account","folder","keywords_sha256","metadata_sha256")),"scope")
    b64bytes(f["folder_name"])
    require(type(f["uidvalidity"]) is int and 1<=f["uidvalidity"]<=UIDMAX and
            type(f["uidnext"]) is int and 1<=f["uidnext"]<=UIDMAX and
            type(f["subscribed"]) is bool and f["special_use"] in (None,"Inbox","Junk","Sent","Drafts","Trash","Archive","Other"),"folder_meta")
    require(isinstance(f["entries"],list) and len(f["entries"])<=MAX_FOLDER_ROWS,"folder_limit")
    ids=set();keys=set()
    for e in f["entries"]:
        entry(e)
        if e["uid"] is not None:
            require(e["uid"] not in ids and e["uid"]<f["uidnext"],"duplicate_or_future_uid")
            ids.add(e["uid"])
        require(e["maildir_key"] not in keys,"duplicate_maildir_key")
        keys.add(e["maildir_key"])
    return f


def plan_delta(previous,current):
    """Classify changes, never silently omit or infer identity from filenames.
    Current payload SHA may be absent during metadata-only preflight; such a
    record always needs verification before it may be called unchanged.
    """
    f=folder(previous);g=folder(current)
    require(all(f[k]==g[k] for k in ("tenant","account","folder","folder_name")),"folder_scope_changed")
    require(f["uidvalidity"]==g["uidvalidity"] and g["uidnext"]>=f["uidnext"],"uidvalidity_or_uidnext_changed")
    old={e["uid"]:e for e in f["entries"] if e["uid"] is not None}
    new={e["uid"]:e for e in g["entries"] if e["uid"] is not None}
    fresh=[];metadata=[];verify=[];same=[]
    for u in sorted(new):
        e=new[u]
        if u not in old:fresh.append(u);continue
        p=old[u]
        if p["payload_sha256"] is None or e["payload_sha256"] is None:
            verify.append(u);continue
        require(p["payload_sha256"]==e["payload_sha256"] and p["bytes"]==e["bytes"],"uid_payload_changed")
        if any(p[k]!=e[k] for k in ("maildir_key","flags","state","mtime_ns","device","inode")):
            metadata.append(u)
        else:same.append(u)
    missing=sorted(set(old)-set(new))
    unassigned=[e["maildir_key"] for e in g["entries"] if e["uid"] is None]
    return {"schema":1,"scope":{"tenant":g["tenant"],"account":g["account"],"folder":g["folder"],"uidvalidity":g["uidvalidity"]},
            "baseline_pin":pin(f),"current_pin":pin(g),"new_copy":fresh,"metadata_delta":metadata,
            "needs_payload_verify":verify,"unchanged_verified":same,"missing_preserve_tombstone":missing,
            "unassigned_validation_only":unassigned,"folder_metadata_changed":any(f[k]!=g[k] for k in ("subscribed","special_use","keywords_sha256","metadata_sha256","uidnext")),
            "global_complete":False}


def partitions(current,uids,byte_limit=MAX_PART,max_rows=MAX_ROWS):
    """Bounded deterministic grouping; bytes include conservative framing.
    A >128 MiB file may be an isolated shard <=256 MiB. No silent truncation.
    """
    g=folder(current)
    require(type(byte_limit) is int and 64*MIB<=byte_limit<=MAX_PART and type(max_rows) is int and 1<=max_rows<=MAX_ROWS,"partition_cap")
    require(isinstance(uids,list) and uids==sorted(set(uids)),"ordered_uids")
    by={e["uid"]:e for e in g["entries"] if e["uid"] is not None}
    out=[];part=[];n=0
    for u in uids:
        require(u in by,"uid_missing")
        e=by[u];size=e["bytes"]+8192
        require(size<=MAX_SINGLE,"oversize_validation_only")
        if part and (n+size>byte_limit or len(part)>=max_rows):
            out.append((part,n));part=[];n=0
        if size>byte_limit:
            require(not part,"partition")
            out.append(([u],size));continue
        part.append(u);n+=size
    if part:out.append((part,n))
    return [{"sequence":i,"uidvalidity":g["uidvalidity"],"folder":g["folder"],
             "snapshot_pin":pin(g),"uids":rows,"estimated_cipher_bound":size}
            for i,(rows,size) in enumerate(out)]


def partial_manifest(baseline,current,proofs):
    """Metadata-only partial coverage. Caller has already verified each real
    receipt signature, exact ciphertext version and content digest. This
    function cannot mark global COMPLETE or apply any tombstone.
    """
    delta=plan_delta(baseline,current)
    old={e["uid"]:e for e in baseline["entries"] if e["uid"] is not None}
    new={e["uid"]:e for e in current["entries"] if e["uid"] is not None}
    checked={}
    for p in proofs:
        require(set(p)=={"uid","uidvalidity","folder","payload_sha256","cipher_sha256","version_id","bytes"} and
                p["uidvalidity"]==current["uidvalidity"] and p["folder"]==current["folder"] and
                type(p["uid"]) is int and p["uid"] not in checked and
                HEX.fullmatch(p["payload_sha256"]) and HEX.fullmatch(p["cipher_sha256"]) and
                isinstance(p["version_id"],str) and re.fullmatch(r"[A-Za-z0-9_-]{1,300}",p["version_id"]) and
                type(p["bytes"]) is int and 0<p["bytes"]<=MAX_SINGLE,"partial_proof")
        e=new.get(p["uid"],old.get(p["uid"]))
        require(e is not None and e["payload_sha256"] is not None and e["payload_sha256"]==p["payload_sha256"] and e["bytes"]==p["bytes"],"partial_payload")
        checked[p["uid"]]=p
    covered_now=sorted(set(checked).intersection(new))
    missing_current=sorted(set(new)-set(checked))
    retained_prior_only=sorted(set(checked)-set(new))
    # UID unassigned and missing source need later reconciliation; never call
    # this output complete even if current visible set happens to be covered.
    return {"schema":1,"status":"PARTIAL","scope":delta["scope"],
            "baseline_pin":delta["baseline_pin"],"current_pin":delta["current_pin"],
            "verified":list(checked[u] for u in sorted(checked)),
            "verified_current_uids":covered_now,"retained_prior_only":retained_prior_only,
            "unverified_current_uids":missing_current,"unassigned_validation_only":delta["unassigned_validation_only"],
            "missing_preserve_tombstone":delta["missing_preserve_tombstone"],
            "metadata_delta":delta["metadata_delta"],"folder_metadata_changed":delta["folder_metadata_changed"],
            "source_payload_verify_pending":delta["needs_payload_verify"],"global_complete":False}
