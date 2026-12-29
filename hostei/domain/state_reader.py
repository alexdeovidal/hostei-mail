#!/usr/bin/env python3
"""Independent HBox state-reader candidate; exact-version GET only, no B2 writes.
Default validates decrypted state in memory and returns counts, never names/data.
Optional restore is explicitly isolated under the operator-approved private scratch.
"""
import argparse
import datetime as dt
import io
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import urllib.parse
import state_backup as b

def read_keys(p):
    # Existing root-private reader env; parse only the two exact B2 entries;
    # never source the file and never expose the values in command arguments.
    vals={}
    for line in b.private_file(p).read_text().splitlines():
        match=re.fullmatch(r"(?:export +)?(B2_APP_KEY_ID|B2_APP_KEY)=(.*)",line.strip())
        if match:
            v=shlex.split(match.group(2))
            b.require(len(v)==1 and match.group(1) not in vals,"reader_key_format")
            vals[match.group(1)]=v[0]
    b.require(set(vals)=={"B2_APP_KEY_ID","B2_APP_KEY"} and all(re.fullmatch(r"[A-Za-z0-9_+/=-]+",v) for v in vals.values()),"reader_key_format")
    return vals

class ScopedCurlReader:
    def __init__(self,env,scratch):
        self.env=env
        self.scratch=b.private_dir(scratch)
    def get_object(self,*,Bucket,Key,VersionId):
        b.require(Bucket==b.BUCKET and Key.startswith(b.PREFIX) and re.fullmatch(re.escape(b.PREFIX)+r"\d{4}-\d{2}-\d{2}/(?:state|complete)\.cms",Key),"reader_prefix")
        b.require(isinstance(VersionId,str) and re.fullmatch(r"[A-Za-z0-9_-]{5,256}",VersionId),"reader_version")
        creds=read_keys(self.env); secret="user = "+json.dumps(creds["B2_APP_KEY_ID"]+":"+creds["B2_APP_KEY"])+"\n"
        url="https://s3."+b.REGION+".backblazeb2.com/"+b.BUCKET+"/"+urllib.parse.quote(Key,safe="/")+"?versionId="+urllib.parse.quote(VersionId,safe="")
        with tempfile.TemporaryDirectory(prefix="hbox-cipher-",dir=self.scratch) as tmp:
            p=Path(tmp); hdr=p/"headers";cipher=p/"cipher"
            proc=subprocess.run(["curl","-q","--config","-","--aws-sigv4","aws:amz:"+b.REGION+":s3","--proto","=https","--max-redirs","0","--connect-timeout","10","--max-time","45","--max-filesize",str(b.MAX_BYTES+16*1024*1024),"--fail","--silent","--show-error","--dump-header",str(hdr),"--output",str(cipher),"--write-out","%{http_code}",url],input=secret.encode(),capture_output=True,timeout=50)
            del secret,creds
            b.require(proc.returncode==0 and proc.stdout==b"200","reader_get_failed")
            hs={k.lower():v.strip() for k,v in (x.split(":",1) for x in hdr.read_text().splitlines() if ":" in x)}
            data=cipher.read_bytes()
            b.require(0<len(data)<=b.MAX_BYTES+16*1024*1024,"reader_size")
            return {"VersionId":hs["x-amz-version-id"],"ObjectLockMode":hs["x-amz-object-lock-mode"],"ObjectLockRetainUntilDate":dt.datetime.fromisoformat(hs["x-amz-object-lock-retain-until-date"].replace("Z","+00:00")),"ContentLength":int(hs["content-length"]),"Body":io.BytesIO(data)}

def verify(reader,receipt,cert,key):
    b.require(set(receipt)=={"archive","marker"},"daily_receipt")
    obj=json.loads(b.decrypt_fixture(b.get_version(reader,receipt["marker"]),cert,key))
    b.require(set(obj)=={"schema","day","image","archive"} and obj["schema"]==1 and obj["image"]==b.IMAGE and b.DAY.fullmatch(obj["day"]) and obj["archive"]==receipt["archive"],"marker_chain")
    b.require(receipt["marker"]["key"]==b.PREFIX+obj["day"]+"/complete.cms" and receipt["archive"]["key"]==b.PREFIX+obj["day"]+"/state.cms","marker_pair")
    raw=b.decrypt_fixture(b.get_version(reader,receipt["archive"]),cert,key)
    _,items=b.validate_archive(raw)
    return raw,len(items)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",required=True)
    p.add_argument("--receipt",required=True)
    p.add_argument("--restore-to")
    args=p.parse_args()
    try:
        cfg=json.loads(b.private_file(args.config).read_text())
        b.require(set(cfg)=={"reader_env","scratch","metadata_cert","metadata_fingerprint","metadata_key","approved_custody"} and cfg["approved_custody"] is True,"custody_approval")
        b.require(b.cert_fingerprint(cfg["metadata_cert"])==cfg["metadata_fingerprint"],"custody_cert_mismatch")
        b.private_file(cfg["metadata_key"])
        rec=json.loads(b.private_file(args.receipt).read_text()); b.require(rec.get("phase")=="complete","marker_missing")
        scratch=b.private_dir(cfg["scratch"]); reader=ScopedCurlReader(cfg["reader_env"],scratch)
        raw,count=verify(reader,rec["receipt"],cfg["metadata_cert"],cfg["metadata_key"])
        if args.restore_to:
            dest=Path(args.restore_to)
            b.require(dest.parent.resolve()==scratch.resolve() and b.SEG.fullmatch(dest.name),"restore_not_private_scratch")
            b.restore_fixture(raw,dest)
        print("INDEPENDENT_HBOX_STATE_VERSION_LOCK_CMS_MANIFEST_OK",count,"isolated_restore" if args.restore_to else "memory_only")
    except Exception:
        print("HBOXAI_STATE_CUSTODY_FAILED_CLOSED",flush=True);raise SystemExit(1) from None
if __name__=="__main__":main()
