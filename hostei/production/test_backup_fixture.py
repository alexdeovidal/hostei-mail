"""Synthetic-only integration of transfer/retention/custody; native runtime
checkpoint proven independently. Here native manifest/chunks are fabricated
opaque fixture to exercise orchestration, never a real mailbox."""
import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

from online_backup import (validate,make_s3,upload_checkpoint,GateError,MOTOR_ID,WEB_ID,cert_fingerprint)
from verify_remote_backup import verify,verify_image_ids

def run(*args):
    subprocess.run(args,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)

def expect_failure(fn,reason):
    try:
        fn()
    except GateError as exc:
        assert reason in str(exc),str(exc)
        print("Negative fixture rejected:",reason,flush=True)
    else:
        raise AssertionError("Gate incorrectly allowed: "+reason)

def fixture_checkpoint(root):
    p=root/"backup-20261229T010000Z";p.mkdir()
    file=p/"data"/"000001.sst"/"000000";file.parent.mkdir(parents=True)
    file.write_bytes(os.urandom(64))
    (p/"manifest.json").write_text(json.dumps({"name":p.name,"version":1,"backend":"rocksDb",
         "key":{"fingerprint":"synthetic-not-a-real-key-fingerprint"},
         "files":[{"name":"000001.sst","size":32,"chunks":[{"len":32,"stored":64,"hash":"synthetic"}]}]}))
    return p,file

def main():
    assert os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="hostei-op-ci-") as tmp:
        root=Path(tmp)
        for folder in ("native","scratch"):
            (root/folder).mkdir(mode=0o700)
        certs={}
        for kind in ("metadata","blob"):
            cert=root/(kind+".crt");key=root/(kind+".pem")
            run("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","3",
                "-subj","/CN=synthetic-"+kind,"-keyout",str(key),"-out",str(cert))
            certs[kind]=(cert,key)
        keys={}
        for kind in ("backup","blob"):
            f=root/(kind+".key")
            f.write_bytes(base64.b64encode(os.urandom(32))+b"\n")
            f.chmod(0o400);keys[kind]=f
        for name in ("active","writer","recovery"):
            (root/(name+".json")).write_text(json.dumps({"access_key_id":"synthetic-"+name,"secret_access_key":"synthetic-"+name}))
        token=root/"token";token.write_text("API_synthetic-not-real")
        creds=lambda n:str(root/(n+".json"))
        c={"active":{"bucket":"hostei-ci-active","region":"us-east-1","prefix":"production/","credentials_file":creds("active")},
           "backup":{"bucket":"hostei-ci-backup","region":"us-east-1","prefix":"checkpoints/synthetic-lab/","credentials_file":creds("writer")},
           "retention":{"mode":"GOVERNANCE","days":1},"image_ids":{"motor":MOTOR_ID,"webmail":WEB_ID},
           "inventory_limit":1000,"max_object_bytes":1024*1024,"timeout_seconds":60,"min_free_bytes":1,
           "native_mount":"/backup","native_dir":str(root/"native"),"scratch_dir":str(root/"scratch"),
           "blob_key_mount":"/run/secrets/hostei-blob.key","backup_key_mount":"/run/secrets/hostei-backup.key",
           "cli_token_file":str(token),"cli_url":"http://127.0.0.1:18080","backup_key_id":"synthetic-backup","blob_key_id":"synthetic-blob",
           "backup_key_file":str(keys["backup"]),"blob_key_file":str(keys["blob"]),
           "custody":{kind+"_cert":str(certs[kind][0]) for kind in certs},
           "version_retention_verified":True,"no_purge_during_window_verified":True,"configuration_recovery_reference":"synthetic-config-reference"}
        c["custody"].update({kind+"_fingerprint":cert_fingerprint(str(certs[kind][0])) for kind in certs})
        validate(c,fixture=True)
        old_web="sha256:5494c2f1266c4a3ca07612f9dbc0ff3e2e043c534598e24581c6e05ddbb3a81c"
        previous_web="sha256:1d9ade3269726f0130c21a292f14f940daf8076a77224377809afeb9781c799f"
        unused_security_web="sha256:8a28de87b1104ca6f95a86f9449ac49bcd0c0c04ef6f8e59bfb047103d370843"
        new_web="sha256:eb2aea6e671888691f9f9f342cd1b82f66ccb67e75c6730c55c2bbb0e34be860"
        assert WEB_ID==new_web
        for approved_web in (old_web,previous_web,new_web):
            verify_image_ids({"motor":MOTOR_ID,"webmail":approved_web})
        for invalid_ids in (None,{},{"motor":MOTOR_ID,"webmail":unused_security_web},{"motor":MOTOR_ID,"webmail":"sha256:"+"0"*64},
                            {"motor":"sha256:"+"0"*64,"webmail":new_web},
                            {"motor":MOTOR_ID,"webmail":new_web,"extra":"invalid"},
                            {"motor":MOTOR_ID,"webmail":[]}):
            expect_failure(lambda:verify_image_ids(invalid_ids),"unapproved_checkpoint_image_ids")
        for stale_web in (old_web,previous_web,unused_security_web):
            old_config=copy.deepcopy(c)
            old_config["image_ids"]["webmail"]=stale_web
            expect_failure(lambda:validate(old_config,fixture=True),"unapproved_image_ids")
        unknown_config=copy.deepcopy(c)
        unknown_config["image_ids"]["webmail"]="sha256:"+"0"*64
        expect_failure(lambda:validate(unknown_config,fixture=True),"unapproved_image_ids")
        print("Fixture dry-run local preflight passed; no network yet.",flush=True)
        active=make_s3(c["active"],fixture=True)
        writer=make_s3(c["backup"],fixture=True)
        recovery=make_s3(dict(c["backup"],credentials_file=creds("recovery")),fixture=True)
        active.create_bucket(Bucket=c["active"]["bucket"])
        active.put_bucket_versioning(Bucket=c["active"]["bucket"],VersioningConfiguration={"Status":"Enabled"})
        writer.create_bucket(Bucket=c["backup"]["bucket"],ObjectLockEnabledForBucket=True)
        active.put_object(Bucket=c["active"]["bucket"],Key="production/synthetic-blob",Body=os.urandom(128))
        # Out-of-scope object must not be read/copied.
        active.put_object(Bucket=c["active"]["bucket"],Key="other/synthetic-excluded",Body=b"not from scope")
        native,chunk=fixture_checkpoint(root/"native")
        receipt=upload_checkpoint(c,active,writer,lambda:native,fixture=True)
        assert receipt["status"]=="UPLOADED_UNVERIFIED"
        checked=verify(recovery,c["backup"]["bucket"],c["backup"]["prefix"],receipt)
        assert checked["status"]=="REMOTE_BYTES_AND_RETENTION_VERIFIED_PENDING_CUSTODY"
        marker=receipt["marker"]
        complete=json.loads(recovery.get_object(Bucket=c["backup"]["bucket"],Key=marker["key"],VersionId=marker["version_id"])["Body"].read())
        assert complete["image_ids"]=={"motor":MOTOR_ID,"webmail":new_web}
        assert sum(obj["kind"]=="opaque_blob" for obj in complete["objects"])==1
        # Prove each capsule decrypts only to correct synthetic key/cert.
        for kind,recipient in (("backup_key","metadata"),("blob_key","blob"),("encrypted_mapping","metadata"),("native_manifest","metadata")):
            ref=next(obj for obj in complete["objects"] if obj["kind"]==kind)
            enc=root/(kind+".cms")
            enc.write_bytes(recovery.get_object(Bucket=c["backup"]["bucket"],Key=ref["key"],VersionId=ref["version_id"])["Body"].read())
            out=root/(kind+".plain")
            cert,key=certs[recipient]
            run("openssl","cms","-decrypt","-binary","-inform","DER","-in",str(enc),
                "-recip",str(cert),"-inkey",str(key),"-out",str(out))
            if kind in ("backup_key","blob_key"):
                material=keys["backup" if kind=="backup_key" else "blob"].read_bytes()
                assert out.read_bytes()==material
                assert material.strip() not in enc.read_bytes()
            if kind=="encrypted_mapping":
                mapping=json.loads(out.read_text())
                assert len(mapping["blobs"])==1 and mapping["blobs"][0]["source_key"]=="production/synthetic-blob"
                assert mapping["native_chunks"][0]["path"]=="data/000001.sst/000000"
            if kind=="native_manifest":
                assert out.read_bytes()==(native/"manifest.json").read_bytes()
        # Negative: incorrect expected remote digest, incomplete checkpoint,
        # source inventory change. No extra COMPLETE marker may be uploaded.
        bad=copy.deepcopy(receipt)
        bad["marker"]["sha256"]="0"*64
        expect_failure(lambda:verify(recovery,c["backup"]["bucket"],c["backup"]["prefix"],bad),"remote_ciphertext_hash_mismatch")
        def markers():
            return sorted(x["Key"] for x in recovery.list_objects_v2(Bucket=c["backup"]["bucket"]).get("Contents",[]) if x["Key"].endswith("/COMPLETE.json"))
        before=markers()
        def mutated():
            active.put_object(Bucket=c["active"]["bucket"],Key="production/synthetic-blob",Body=os.urandom(128))
            return native
        expect_failure(lambda:upload_checkpoint(c,active,writer,mutated,fixture=True),"active_inventory_changed")
        assert markers()==before
        chunk.write_bytes(b"truncated")
        expect_failure(lambda:upload_checkpoint(c,active,writer,lambda:native,fixture=True),"native_chunk_size_mismatch")
        assert markers()==before
        print("PASS: scoped versioned copy, manifest-last, immutable headers/readback, separate real CMS capsules and mapping, fail-closed inventory/size/digest.")
        print("Moto does not enforce IAM; native source checkpoint here is fabricated ciphertext fixture; no real B2 or production access.")

if __name__=="__main__":
    main()
