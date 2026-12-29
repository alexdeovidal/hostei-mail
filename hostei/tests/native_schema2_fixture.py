"""Native exact-runtime schema2 integration, synthetic GitHub CI only."""
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import smtplib
import subprocess
import time
import uuid
from email.message import EmailMessage

import boto3
import imaplib
import ipaddress
import re
import sys
import io
from datetime import datetime, timezone, timedelta
from contextlib import closing
from botocore.config import Config
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"production"))
from backup_schema2_prototype import (Item, CmsSealer, CmsOpener, GateError, build_checkpoint, verify_checkpoint, canon, iso, MOTOR_ID, WEB_ID)
from schema2_s3_adapter import (S3BackupWriter,S3BackupReader,S3SourceReader,WriterWithCustodyProof)
from online_backup import verify_native
from s3_smoke import assert_runner,repeat_until,locate_message,verify_message,HOST,PW,SENDER,RECIPIENT

IMAGE="hostei-stalwart:hardened-candidate"
ROOT=Path(os.environ["RUNNER_TEMP"])/"hostei-native-backup-fixture"
KEYS=ROOT/"keys"
BACKUP=ROOT/"backup"
CLI=["integration/stalwart/stalwart-cli"]
ENV=dict(os.environ,STALWART_URL="http://127.0.0.1:18080",
         STALWART_USER="admin",STALWART_PASSWORD="bootstrap-secret")
BASE=["docker","run","-d","--user","2000:2000","--cap-drop","ALL","--security-opt","no-new-privileges",
      "--read-only","--tmpfs","/tmp:rw,nosuid,nodev,mode=1777","--sysctl","net.ipv4.ip_unprivileged_port_start=0"]
PORTS=[] # No published ports on fixture containers; host accesses internal bridge IP.
SOURCE_BUCKET="hostei-native-source"
RESTORE_BUCKET="hostei-native-restored"

def run(*args,**kw):
    return subprocess.run(args,check=True,timeout=180,**kw)

def cli(*args,**kwargs):
    return run(*(CLI+list(args)),env=ENV,**kwargs)

def internal_ip(name,network):
    info=json.loads(subprocess.check_output(["docker","network","inspect",network],text=True))[0]
    assert info["Internal"] is True
    nets=json.loads(subprocess.check_output(["docker","inspect",name,"--format","{{json .NetworkSettings.Networks}}"],text=True))
    address=nets[network]["IPAddress"]
    assert ipaddress.IPv4Address(address) in ipaddress.IPv4Network("172.16.0.0/12")
    return address

def set_runtime(name,network):
    global HOST
    HOST=internal_ip(name,network)
    ENV["STALWART_URL"]="http://"+HOST+":8080"

def ready(user="alice@example.org",pw="test-pass-123"):
    return subprocess.run(["curl","-fsS","-u",user+":"+pw,ENV["STALWART_URL"]+"/jmap/session"],
        stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0

def restart(name):
    run("docker","restart",name)
    repeat_until(ready,seconds=120)

def s3(bucket,network,moto_name,credential):
    run("docker","run","-d","--name",moto_name,"--network",network,"--network-alias","hostei-moto",
        "ghcr.io/getmoto/motoserver:5.1.18")
    endpoint="http://"+internal_ip(moto_name,network)+":5000"
    repeat_until(lambda:subprocess.run(["curl","-fsS",endpoint+"/"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0)
    client=boto3.client("s3",endpoint_url=endpoint,region_name="us-east-1",
        aws_access_key_id=credential,aws_secret_access_key="synthetic-"+credential,
        config=boto3.session.Config(s3={"addressing_style":"path"}))
    client.create_bucket(Bucket=bucket)
    client.put_bucket_versioning(Bucket=bucket,VersioningConfiguration={"Status":"Enabled"})
    return client

def set_bucket_plan(bucket,credential):
    cfg={"@type":"S3","bucket":bucket,
         "region":{"@type":"Custom","url":"http://hostei-moto:5000","region":"us-east-1"},
         "accessKeyId":{"@type":"Value","value":credential},
         "secretKey":{"@type":"Value","secret":"synthetic-"+credential},
         "sessionToken":{"@type":"None"},"keyPrefix":"production/","verifyAfterWrite":True,"allowInvalidCerts":False,"timeout":5000,"maxRetries":1}
    p=ROOT/"s3-plan.ndjson"
    p.write_text(json.dumps({"@type":"update","object":"BlobStore","value":cfg})+"\n")
    try:
        cli("apply","--file",str(p),"--quiet")
    finally:
        p.unlink(missing_ok=True)

def create_key(description,path):
    cli("create","SymmetricKey","--field","description="+description,
        "--field",'key={"@type":"File","filePath":"'+path+'"}',
        "--field","cipher=aes256Gcm")
    records=[json.loads(line) for line in cli("query","SymmetricKey","--json",capture_output=True,text=True).stdout.splitlines() if line.strip()]
    ids=[record["id"] for record in records if record.get("description")==description]
    assert len(ids)==1
    return ids[0]

def send(marker,attachment):
    msg=EmailMessage()
    msg["From"],msg["To"],msg["Subject"]=SENDER,RECIPIENT,marker
    msg.set_content("Mensagem fictícia: "+marker)
    msg.add_attachment(attachment,maintype="application",subtype="octet-stream",filename="teste.bin")
    with smtplib.SMTP(HOST,587,timeout=30) as smtp:
        smtp.login(SENDER,PW)
        assert not smtp.send_message(msg)
    verify_message(repeat_until(lambda:locate_message(marker)),marker,attachment)

def create_volume(name):
    run("docker","volume","create",name)

def boot_fresh():
    run("docker","network","create","--internal","hostei-native-source-net")
    create_volume("hostei-native-source-data")
    create_volume("hostei-native-source-config")
    run(*(BASE+["--name","hostei-native-source","--network","hostei-native-source-net"]+PORTS+
        ["-e","STALWART_RECOVERY_ADMIN=admin:bootstrap-secret",
         "-v","hostei-native-source-data:/var/lib/stalwart","-v","hostei-native-source-config:/etc/stalwart",
         "-v",str(KEYS)+":/keys:ro","-v",str(BACKUP)+":/backup",IMAGE]))
    set_runtime("hostei-native-source","hostei-native-source-net")
    repeat_until(lambda:ready("admin","bootstrap-secret"),seconds=120)
    cli("apply","--file","integration/stalwart/plan-bootstrap.ndjson","--quiet")
    run("docker","restart","hostei-native-source")
    repeat_until(lambda:ready("admin","bootstrap-secret"),seconds=120)
    rows=[json.loads(line) for line in cli("query","Domain","--json",capture_output=True,text=True).stdout.splitlines() if line.strip()]
    assert len(rows)==1
    p=ROOT/"accounts.ndjson"
    p.write_text(Path("integration/stalwart/plan-accounts.ndjson.tpl").read_text().replace("${DOMAIN_ID}",rows[0]["id"]).replace("${TEST_ACCOUNT_PASSWORD}","test-pass-123"))
    # Actual template uses shell-style placeholders, not source credentials.
    cli("apply","--file",str(p),"--quiet")
    p.unlink()
    restart("hostei-native-source")

def pid(name):
    return int(subprocess.check_output(["docker","inspect",name,"--format","{{.State.Pid}}"],text=True).strip())

def digest(data):
    return hashlib.sha256(data).hexdigest()

def native_restore(name,volume,backup_path,backup_name,key,expect_failure=None):
    create_volume(volume)
    cmd=["docker","run","--rm","--name",name,"--network","none","--user","2000:2000","--cap-drop","ALL",
         "--security-opt","no-new-privileges","--read-only","--tmpfs","/tmp:rw,nosuid,nodev,mode=1777",
         "-v",volume+":/var/lib/stalwart","-v",str(ROOT/"config.json")+":/etc/stalwart/config.json:ro",
         "-v",str(KEYS)+":/keys:ro","-v",str(backup_path)+":/backup:ro",IMAGE,
         "--config","/etc/stalwart/config.json","--restore-backup","/backup",
         "--backup-name",backup_name,"--backup-key-file","/keys/"+key]
    result=subprocess.run(cmd,text=True,capture_output=True,timeout=180)
    if expect_failure:
        assert result.returncode!=0, "Invalid backup was accepted"
        logs=(result.stdout+result.stderr).lower()
        assert expect_failure in logs,logs[-1000:]
        print("Negative test rejected:",expect_failure,flush=True)
    else:
        assert result.returncode==0,(result.stdout+result.stderr)[-1000:]
        print("Native restore command succeeded",flush=True)


INSTALL="native_schema2_fixture"
MODE="COMPLIANCE"
BACKUP_BUCKET="hostei-native-schema2-backup"
IMAGES={"motor":MOTOR_ID,"webmail":WEB_ID}

def hash_file(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()

def snapshot_digest(items):
    h=hashlib.sha256()
    for x in sorted(items,key=lambda z:(z.kind,z.key)):
        h.update(canon(x.document())+b"\n")
    return h.hexdigest()

def pin_inventory(source):
    items=list(source.list_stable_latest())
    assert items
    return sorted(items,key=lambda x:x.key)

def fixture_client(endpoint,role):
    return boto3.client("s3",endpoint_url=endpoint,region_name="us-east-1",
                        aws_access_key_id="synthetic-"+role,aws_secret_access_key="synthetic-"+role,
                        config=Config(s3={"addressing_style":"path"},retries={"total_max_attempts":1,"mode":"standard"}))

def separate_backup_moto():
    run("docker","network","create","--internal","hostei-native-schema2-backup-net")
    run("docker","run","-d","--name","hostei-native-schema2-backup-moto","--network","hostei-native-schema2-backup-net",
        "ghcr.io/getmoto/motoserver:5.1.18")
    endpoint="http://"+internal_ip("hostei-native-schema2-backup-moto","hostei-native-schema2-backup-net")+":5000"
    repeat_until(lambda:subprocess.run(["curl","-fsS",endpoint+"/"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0)
    c=fixture_client(endpoint,"setup")
    c.create_bucket(Bucket=BACKUP_BUCKET,ObjectLockEnabledForBucket=True)
    c.put_bucket_versioning(Bucket=BACKUP_BUCKET,VersioningConfiguration={"Status":"Enabled"})
    return endpoint

def create_cms_cert(name,root):
    cert=root/(name+".crt");key=root/(name+".pem")
    run("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","3",
        "-subj","/CN=Synthetic-"+name,"-keyout",str(key),"-out",str(cert),
        stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    return cert,key

def send_to(sender,recipient,marker,attachment):
    msg=EmailMessage()
    msg["From"],msg["To"],msg["Subject"]=sender,recipient,marker
    msg.set_content("Mensagem fictícia: "+marker)
    msg.add_attachment(attachment,maintype="application",subtype="octet-stream",filename="teste.bin")
    with smtplib.SMTP(HOST,587,timeout=30) as smtp:
        smtp.login(sender,PW)
        assert not smtp.send_message(msg)
    result=repeat_until(lambda:mail_snapshot(recipient,"INBOX",marker))
    return result

def mail_snapshot(user,folder,marker):
    with imaplib.IMAP4(HOST,143,timeout=10) as m:
        m.login(user,PW)
        assert m.select(folder,readonly=True)[0]=="OK"
        typ,ids=m.uid("search",None,"HEADER","Subject",marker)
        assert typ=="OK"
        if not ids[0]:return None
        uids=ids[0].split()
        assert len(uids)==1
        typ,data=m.uid("fetch",uids[0],"(FLAGS INTERNALDATE BODY.PEEK[])")
        assert typ=="OK"
        meta,raw=next(part for part in data if isinstance(part,tuple))
        flags=sorted(x for x in imaplib.ParseFlags(meta) if x!=b"\\Recent")
        date=re.search(rb'INTERNALDATE "([^"]+)"',meta)
        assert date
        return (hashlib.sha256(raw).hexdigest(),len(raw),flags,date.group(1))

def copy_flagged_folder(user,marker):
    with imaplib.IMAP4(HOST,143,timeout=10) as m:
        m.login(user,PW)
        assert m.create("Projeto-Fixture")[0]=="OK"
        assert m.subscribe("Projeto-Fixture")[0]=="OK"
        assert m.select("INBOX")[0]=="OK"
        typ,ids=m.uid("search",None,"HEADER","Subject",marker)
        assert typ=="OK" and len(ids[0].split())==1
        assert m.uid("copy",ids[0],"Projeto-Fixture")[0]=="OK"
        assert m.select("Projeto-Fixture")[0]=="OK"
        typ,ids=m.uid("search",None,"HEADER","Subject",marker)
        assert typ=="OK" and len(ids[0].split())==1
        assert m.uid("store",ids[0],"+FLAGS.SILENT","(\\Seen \\Flagged)")[0]=="OK"
    s=mail_snapshot(user,"Projeto-Fixture",marker)
    assert b"\\Seen" in s[2] and b"\\Flagged" in s[2]
    return s

def snapshot_folders(user):
    with imaplib.IMAP4(HOST,143,timeout=10) as m:
        m.login(user,PW)
        status,folders=m.list()
        status2,subscribed=m.lsub()
        assert status=="OK" and status2=="OK"
        return sorted(folders),sorted(subscribed)

class CheckpointSnapshot:
    """Only fixture: confirmed quiescent exact bucket Inventory before and
    after native checkpoint while source motor stays ready. For concurrent
    production writes, must establish authoritative reference closure and
    prevent source version purge through verification first."""
    def __init__(self,source,known_blobs,local,original_pid):
        self.source,self.known_blobs,self.local,self.original_pid=source,known_blobs,local,original_pid
        self.local_items=[]
        for (kind,logical_key),path in local.items():
            self.local_items.append(Item(kind,logical_key,hash_file(path),path.stat().st_size))
        self.items=self.known_blobs+self.local_items
        self.digest=snapshot_digest(self.items)
    def entries(self):
        return iter(self.items)
    def read(self,item):
        if item.kind=="blob":
            return self.source.read(item)
        path=self.local[item.kind,item.key]
        assert hash_file(path)==item.source_version and path.stat().st_size==item.size
        return item.source_version,path.open("rb")
    def guard(self,digest):
        if digest!=self.digest or not ready() or pid("hostei-native-source")!=self.original_pid:
            return False
        try:
            if not all(self.source.prove_exact(i) for i in self.known_blobs):
                return False
        except Exception:
            return False
        return all(hash_file(self.local[i.kind,i.key])==i.source_version and
                   self.local[i.kind,i.key].stat().st_size==i.size for i in self.local_items)

class FileStagingSink:
    """All verified bytes into fresh, private staging filesystem only.
    No production paths/no activation. Keys and manifest remain CMS encrypted."""
    def __init__(self,path):
        self.path=path;path.mkdir(mode=0o700);self.active=None;self.committed=False;self.aborted=False
    def begin(self,item):
        assert self.active is None
        if item["kind"]=="blob":
            rel=Path("opaque")/item["key"]
        elif item["kind"]=="native_chunk":
            rel=Path("native")/item["key"]
        else:
            rel=Path("capsules")/(item["kind"]+".cms")
        # Schema validator guarantees safe paths; assert again at filesystem edge.
        assert not rel.is_absolute() and ".." not in rel.parts
        f=self.path/rel
        assert f.resolve().is_relative_to(self.path.resolve())
        f.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        self.active=f.open("xb")
    def write(self,data):
        self.active.write(data)
    def finish(self,item):
        self.active.close();self.active=None
    def commit(self):
        assert self.active is None
        self.committed=True
    def abort(self):
        if self.active:
            self.active.close();self.active=None
        self.aborted=True

def create_cms_capsule(path,sealer,plaintext):
    path.write_bytes(sealer.seal(plaintext))
    return path

def main():
    global KEYS,BACKUP
    assert_runner()
    ROOT.mkdir(mode=0o700)
    # Runtime user 2000 must traverse parent via bind mount paths. ROOT itself
    # is not mounted, private Python scratch/custody dirs stay mode 0700.
    KEYS.mkdir()
    BACKUP.mkdir()
    values={n:base64.b64encode(os.urandom(32))+b"\n" for n in ("blob.key","backup.key")}
    for n,raw in values.items():
        f=KEYS/n;f.write_bytes(raw)
        run("sudo","chown","2000:2000",str(f))
        run("sudo","chmod","400",str(f))
    run("sudo","chown","2000:2000",str(BACKUP))
    boot_fresh()
    source=s3(SOURCE_BUCKET,"hostei-native-source-net","hostei-native-source-moto","source-fixture")
    set_bucket_plan(SOURCE_BUCKET,"source-fixture")
    blob_id=create_key("native-schema2-fixture-blob","/keys/blob.key")
    backup_id=create_key("native-schema2-fixture-backup","/keys/backup.key")
    cli("update","Email","--field","blobEncryptionKey="+blob_id)
    cli("update","FileStorage","--field","blobEncryptionKey="+blob_id)
    cli("update","DataRetention","--field",'backupTarget={"@type":"FileSystem","path":"/backup"}',
        "--field","backupCompression=zstd","--field","backupVerify=full","--field","backupEncryptionKey="+backup_id)
    restart("hostei-native-source")
    a="schema2-alice-"+uuid.uuid4().hex; b="schema2-bob-"+uuid.uuid4().hex
    alice=send_to("bob@example.org","alice@example.org",a,os.urandom(524288))
    bob=send_to("alice@example.org","bob@example.org",b,os.urandom(1048576))
    flagged=copy_flagged_folder("alice@example.org",a)
    # Record final flags after COPY and explicit Seen/Flagged.
    alice=mail_snapshot("alice@example.org","INBOX",a)
    folders={u:snapshot_folders(u) for u in ("alice@example.org","bob@example.org")}
    source_endpoint=source.meta.endpoint_url
    before_client=S3SourceReader(fixture_client(source_endpoint,"source-reader"),SOURCE_BUCKET,fixture=True,fixture_endpoint=source_endpoint)
    inventoried=pin_inventory(before_client)
    initial_pid=pid("hostei-native-source")
    began=time.monotonic()
    cli("create","Task/StoreMaintenance","--field","maintenanceType=backup",
        "--field",'status={"@type":"Pending","due":"2025-01-01T00:00:00Z"}')
    manifests=[]
    while time.monotonic()-began<120:
        assert pid("hostei-native-source")==initial_pid and ready()
        manifests=list(BACKUP.glob("backup-*/manifest.json"))
        if manifests:break
        time.sleep(0.5)
    assert len(manifests)==1 and pin_inventory(before_client)==inventoried, "Fixture source snapshot not stable"
    native=manifests[0].parent
    manifest,chunks=verify_native(native)
    # Config custody: use only encrypted fixture copies for schema2 and
    # restore; no original key or config path handed to restored runtime.
    run("docker","cp","hostei-native-source:/etc/stalwart/config.json",str(ROOT/"original-config.json"))
    custody=ROOT/"custody";custody.mkdir(mode=0o700)
    mc,mk=create_cms_cert("metadata",custody)
    bc,bk=create_cms_cert("blob",custody)
    assert mc.read_bytes()!=bc.read_bytes()
    metadata_sealer=CmsSealer(mc)
    blob_sealer=CmsSealer(bc)
    capsules=ROOT/"capsules";capsules.mkdir(mode=0o700)
    local={("native_chunk",rel):p for rel,p in chunks}
    local["native_manifest","native-manifest.cms"]=create_cms_capsule(capsules/"native-manifest.cms",metadata_sealer,manifest.read_bytes())
    local["backup_key","backup-key.cms"]=create_cms_capsule(capsules/"backup-key.cms",metadata_sealer,values["backup.key"])
    local["blob_key","blob-key.cms"]=create_cms_capsule(capsules/"blob-key.cms",blob_sealer,values["blob.key"])
    local["config_capsule","configuration.cms"]=create_cms_capsule(capsules/"configuration.cms",metadata_sealer,(ROOT/"original-config.json").read_bytes())
    snap=CheckpointSnapshot(before_client,inventoried,local,initial_pid)
    # Deliberately mutate live fixture after quiescent capture, before copy.
    # The retained exact versions are sufficient for this fixture, not proof
    # of production lifecycle protection or arbitrary concurrent capture.
    post="after-schema2-"+uuid.uuid4().hex
    send_to("alice@example.org","bob@example.org",post,b"after checkpoint")
    assert pin_inventory(before_client)!=inventoried and snap.guard(snap.digest)
    backup_endpoint=separate_backup_moto()
    writer=S3BackupWriter(fixture_client(backup_endpoint,"backup-writer"),BACKUP_BUCKET,INSTALL,fixture=True,fixture_endpoint=backup_endpoint)
    recovery=S3BackupReader(fixture_client(backup_endpoint,"backup-reader"),BACKUP_BUCKET,INSTALL,fixture=True,fixture_endpoint=backup_endpoint)
    checkpoint_id=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+uuid.uuid4().hex
    scratch=ROOT/"scratch";scratch.mkdir(mode=0o700)
    receipt,stats=build_checkpoint(installation=INSTALL,checkpoint=checkpoint_id,snapshot=snap,
        snapshot_digest=snap.digest,store=WriterWithCustodyProof(writer,recovery),sealer=metadata_sealer,
        index_path=scratch/"writer.sqlite",mode=MODE,horizon=iso(datetime.now(timezone.utc)+timedelta(days=31)),
        image_ids=IMAGES,part_size=262144,shard_size=65536)
    assert pid("hostei-native-source")==initial_pid and ready()
    assert snap.guard(snap.digest)
    stage=ROOT/"restored-staging"
    sink=FileStagingSink(stage)
    r=verify_checkpoint(installation=INSTALL,receipt=receipt,store=recovery,opener=CmsOpener(mc,mk),
                        index_path=scratch/"verified.sqlite",sink=sink)
    assert sink.committed and not sink.aborted and r["records"]==len(snap.items)
    # New writes already happened before transfer; source retains new mail,
    # recovered checkpoint must exclude it and keep earlier exact versions.
    assert pid("hostei-native-source")==initial_pid and snap.guard(snap.digest)
    assert mail_snapshot("bob@example.org","INBOX",post) is not None
    run("docker","stop","--time","30","hostei-native-source")
    run("docker","rm","-f","hostei-native-source","hostei-native-source-moto")
    run("docker","network","rm","hostei-native-source-net")
    # Reconstruct the native backup from schema2 retrieval only.
    restored_backup=ROOT/"restored-backup";restored_backup.mkdir()
    rebuilt=restored_backup/native.name
    rebuilt.mkdir()
    shutil.move(str(stage/"native"/"data"),str(rebuilt/"data"))
    metadata_opener=CmsOpener(mc,mk);blob_opener=CmsOpener(bc,bk)
    def uncaps(kind,opener):
        return opener.open((stage/"capsules"/(kind+".cms")).read_bytes())
    (rebuilt/"manifest.json").write_bytes(uncaps("native_manifest",metadata_opener))
    restored_keys=ROOT/"restored-keys";restored_keys.mkdir()
    for kind,name,opener in (("backup_key","backup.key",metadata_opener),("blob_key","blob.key",blob_opener)):
        f=restored_keys/name;f.write_bytes(uncaps(kind,opener));assert f.read_bytes()==values[name]
        run("sudo","chown","2000:2000",str(f));run("sudo","chmod","400",str(f))
    try:
        metadata_opener.open((stage/"capsules"/"blob_key.cms").read_bytes())
    except GateError:pass
    else:raise AssertionError("separate blob custodian not enforced")
    config=ROOT/"config.json";config.write_bytes(uncaps("config_capsule",metadata_opener))
    assert config.read_bytes()==(ROOT/"original-config.json").read_bytes()
    run("sudo","chown","2000:2000",str(config));run("sudo","chmod","400",str(config))
    restored_manifest,restored_chunks=verify_native(rebuilt)
    assert hash_file(restored_manifest)==hash_file(manifest)
    assert [(rel,hash_file(p)) for rel,p in restored_chunks]==[(rel,hash_file(p)) for rel,p in chunks]
    # Restore command isolated from any network. Its globals now specify only
    # reconstituted files, not the original native backup or key volume.
    run("sudo","chown","-R","2000:2000",str(restored_backup))
    KEYS=restored_keys;BACKUP=restored_backup
    native_restore("hostei-native-restore-command","hostei-native-restored-data",BACKUP,rebuilt.name,"backup.key")
    run("docker","network","create","--internal","hostei-native-restore-net")
    restored=s3(RESTORE_BUCKET,"hostei-native-restore-net","hostei-native-restore-moto","restore-fixture")
    for item in inventoried:
        src=stage/"opaque"/item.key
        assert src.stat().st_size==item.size
        raw=src.read_bytes() # synthetic fixture max ~1MiB; production must stream
        restored.put_object(Bucket=RESTORE_BUCKET,Key=item.key,Body=raw)
        assert digest(restored.get_object(Bucket=RESTORE_BUCKET,Key=item.key)["Body"].read())==hash_file(src)
    run(*(BASE+["--name","hostei-native-restored","--network","hostei-native-restore-net"]+PORTS+
         ["-e","STALWART_RECOVERY_ADMIN=admin:bootstrap-secret","-v","hostei-native-restored-data:/var/lib/stalwart",
          "-v",str(config)+":/etc/stalwart/config.json:ro","-v",str(KEYS)+":/keys:ro","-v",str(BACKUP)+":/backup:ro",IMAGE]))
    set_runtime("hostei-native-restored","hostei-native-restore-net")
    repeat_until(ready,seconds=120)
    set_bucket_plan(RESTORE_BUCKET,"restore-fixture")
    restart("hostei-native-restored")
    assert mail_snapshot("alice@example.org","INBOX",a)==alice
    assert mail_snapshot("bob@example.org","INBOX",b)==bob
    assert mail_snapshot("alice@example.org","Projeto-Fixture",a)==flagged
    assert {u:snapshot_folders(u) for u in folders}==folders
    assert mail_snapshot("bob@example.org","INBOX",post) is None
    send_to("bob@example.org","alice@example.org","schema2-restored-"+uuid.uuid4().hex,b"delivery after restore")
    print("SCHEMA2_NATIVE_RESTORE_PASS: exact motor digest, online isolated quiescent checkpoint,",
          len(inventoried),"opaque pinned blobs,",len(chunks),"native chunks,",
          "two accounts, raw MIME/flags/internal dates, folders/subscriptions, post-point exclusion and new delivery.",flush=True)
    print("Moto/fixture only; no B2, concurrent arbitrary writes, live credentials or production changes.",flush=True)

if __name__=="__main__":
    main()
