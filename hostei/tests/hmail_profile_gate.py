"""Hmail profile gate: exact prior native-online fixture plus isolated browser/account/avatar tests. Synthetic GitHub CI only. Base: hostei-backup-online-lab 57c12b4c489bc4419e363e099f0270a99a9f6410."""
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
from s3_smoke import assert_runner,repeat_until,locate_message,verify_message,HOST,PW,SENDER,RECIPIENT

IMAGE="hostei-stalwart:hardened-candidate"
ROOT=Path(os.environ["RUNNER_TEMP"])/"hostei-native-backup-fixture"
KEYS=ROOT/"keys"
BACKUP=ROOT/"backup"
CLI=["integration/stalwart/stalwart-cli"]
ENV=dict(os.environ,STALWART_URL="http://127.0.0.1:18080",
         STALWART_USER="admin",STALWART_PASSWORD="bootstrap-secret")
BASE=["docker","run","-d","--dns","127.0.0.1","--user","2000:2000","--cap-drop","ALL","--security-opt","no-new-privileges",
      "--read-only","--tmpfs","/tmp:rw,nosuid,nodev,mode=1777","--sysctl","net.ipv4.ip_unprivileged_port_start=0"]
PORTS=["-p","127.0.0.1:18080:8080","-p","127.0.0.1:1025:587","-p","127.0.0.1:1143:143"]
SOURCE_BUCKET="hostei-native-source"
RESTORE_BUCKET="hostei-native-restored"

def run(*args,**kw):
    return subprocess.run(args,check=True,timeout=180,**kw)

def cli(*args,**kwargs):
    return run(*(CLI+list(args)),env=ENV,**kwargs)

def ready(user="alice@example.org",pw="test-pass-123"):
    return subprocess.run(["curl","-fsS","-u",user+":"+pw,"http://127.0.0.1:18080/jmap/session"],
        stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0

def restart(name):
    run("docker","restart",name)
    repeat_until(ready,seconds=120)

def s3(bucket,network,moto_name,credential):
    run("docker","run","-d","--dns","127.0.0.1","--name",moto_name,"--network",network,"--network-alias","hostei-moto",
        "-p","127.0.0.1:5000:5000","ghcr.io/getmoto/motoserver:5.1.18")
    repeat_until(lambda:subprocess.run(["curl","-fsS","http://127.0.0.1:5000/"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0)
    client=boto3.client("s3",endpoint_url="http://127.0.0.1:5000",region_name="us-east-1",
        aws_access_key_id=credential,aws_secret_access_key="synthetic-"+credential,
        config=boto3.session.Config(s3={"addressing_style":"path"}))
    client.create_bucket(Bucket=bucket)
    return client

def set_bucket_plan(bucket,credential):
    cfg={"@type":"S3","bucket":bucket,
         "region":{"@type":"Custom","url":"http://hostei-moto:5000","region":"us-east-1"},
         "accessKeyId":{"@type":"Value","value":credential},
         "secretKey":{"@type":"Value","secret":"synthetic-"+credential},
         "sessionToken":{"@type":"None"},"verifyAfterWrite":True,"allowInvalidCerts":False,"timeout":5000,"maxRetries":1}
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
    with smtplib.SMTP(HOST,1025,timeout=30) as smtp:
        smtp.login(SENDER,PW)
        assert not smtp.send_message(msg)
    verify_message(repeat_until(lambda:locate_message(marker)),marker,attachment)

def create_volume(name):
    run("docker","volume","create",name)

# Docker's --internal mode prevents host-published loopback access. Instead
# keep the test's bridge routable from its disposable CI host and drop NEW
# traffic out of the bridge and to the host itself. Established replies to
# runner-initiated loopback requests still work. Same-bridge Moto/JMAP work.
BRIDGES={"hostei-native-source-net":"hmail-av-src","hostei-native-restore-net":"hmail-av-rst"}
def isolated_network(network):
    bridge=BRIDGES[network]
    run("docker","network","create","--opt","com.docker.network.bridge.name="+bridge,network)
    assert subprocess.check_output(["docker","network","inspect",network,"--format","{{.EnableIPv6}}"],text=True).strip()=="false"
    forward=["-i",bridge,"!","-o",bridge,"-m","conntrack","--ctstate","NEW","-j","REJECT"]
    local=["-i",bridge,"-m","conntrack","--ctstate","NEW","-j","REJECT"]
    run("sudo","iptables","-w","-I","DOCKER-USER","1",*forward)
    run("sudo","iptables","-w","-I","INPUT","1",*local)
    run("sudo","iptables","-w","-C","DOCKER-USER",*forward)
    run("sudo","iptables","-w","-C","INPUT",*local)

def boot_fresh():
    isolated_network("hostei-native-source-net")
    create_volume("hostei-native-source-data")
    create_volume("hostei-native-source-config")
    run(*(BASE+["--name","hostei-native-source","--network","hostei-native-source-net"]+PORTS+
        ["-e","STALWART_RECOVERY_ADMIN=admin:bootstrap-secret",
         "-v","hostei-native-source-data:/var/lib/stalwart","-v","hostei-native-source-config:/etc/stalwart",
         "-v",str(KEYS)+":/keys:ro","-v",str(BACKUP)+":/backup",IMAGE]))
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

# The production-candidate webmail runs in the same isolated Docker network.
# Its browser-visible JMAP endpoint is the host loopback, mirrored inside the
# webmail container by a local-only Node TCP forwarder to the fixture motor.
def start_webmail(network, motor):
    run("docker","run","-d","--dns","127.0.0.1","--name","hostei-profile-webmail","--network",network,
        "--user","1001:0","--cap-drop","ALL","--security-opt","no-new-privileges",
        "-p","127.0.0.1:13000:3000",
        "-e","APP_NAME=Hmail","-e","NO_THIRD_PARTY_TRAFFIC=true",
        "-e","BULWARK_TELEMETRY=off","-e","BULWARK_UPDATE_CHECK=off",
        "-e","JMAP_SERVER_URL=http://127.0.0.1:18080",
        "-e","STALWART_FEATURES=true","-e","ALLOW_CUSTOM_JMAP_ENDPOINT=false",
        "-e","SESSION_SECRET=synthetic-fixture-only-0123456789-not-a-real-secret",
        "hostei-webmail:profile-gate")
    proxy="const net=require('net'); net.createServer(a=>{const b=net.connect(8080,'"+motor+"'); a.pipe(b); b.pipe(a); a.on('error',()=>b.destroy()); b.on('error',()=>a.destroy());}).listen(18080,'127.0.0.1');"
    run("docker","exec","-d","hostei-profile-webmail","node","-e",proxy)
    repeat_until(lambda:subprocess.run(["curl","-fsS","http://127.0.0.1:13000/api/health/live"],
        stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0,seconds=90)

def profile_ui(mode):
    subprocess.run(["node","hostei/tests/hmail_profile_ui.mjs",mode,str(ROOT/"profile-state.json")],
        check=True,timeout=360)

def stop_webmail():
    run("docker","rm","-f","-v","hostei-profile-webmail")

def main():
    assert_runner()
    ROOT.mkdir()
    KEYS.mkdir()
    BACKUP.mkdir()
    # Separate random synthetic keys; fixture only, no uploads or Git.
    values={name:os.urandom(32) for name in ("blob.key","backup.key","wrong.key")}
    assert len(set(values.values()))==3
    for name,value in values.items():
        f=KEYS/name
        f.write_bytes(base64.b64encode(value)+b"\n")
        run("sudo","chown","2000:2000",str(f))
        run("sudo","chmod","400",str(f))
    run("sudo","chown","2000:2000",str(BACKUP))
    boot_fresh()
    source=s3(SOURCE_BUCKET,"hostei-native-source-net","hostei-native-source-moto","source-fixture")
    set_bucket_plan(SOURCE_BUCKET,"source-fixture")
    blob_id=create_key("native-fixture-blob","/keys/blob.key")
    backup_id=create_key("native-fixture-backup","/keys/backup.key")
    assert blob_id!=backup_id
    cli("update","Email","--field","blobEncryptionKey="+blob_id)
    cli("update","FileStorage","--field","blobEncryptionKey="+blob_id)
    cli("update","DataRetention","--field",'backupTarget={"@type":"FileSystem","path":"/backup"}',
        "--field","backupCompression=zstd","--field","backupVerify=full","--field","backupEncryptionKey="+backup_id)
    restart("hostei-native-source")
    marker="native-online-"+uuid.uuid4().hex
    attachment=os.urandom(1024*1024)
    send(marker,attachment)
    start_webmail("hostei-native-source-net","hostei-native-source")
    profile_ui("source")
    initial_pid=pid("hostei-native-source")
    began=time.monotonic()
    cli("create","Task/StoreMaintenance","--field","maintenanceType=backup",
        "--field",'status={"@type":"Pending","due":"2025-01-01T00:00:00Z"}')
    checkpoints=[]
    while time.monotonic()-began<120:
        assert pid("hostei-native-source")==initial_pid and ready(), "Source stopped or unready during checkpoint"
        checkpoints=list(BACKUP.glob("backup-*/manifest.json"))
        if checkpoints:
            break
        time.sleep(0.5)
    assert len(checkpoints)==1, "Native backup did not write manifest"
    manifest=checkpoints[0]
    name=manifest.parent.name
    data=json.loads(manifest.read_text())
    assert data["key"]["fingerprint"] and data["files"], "Encrypted native manifest missing"
    print("Native online checkpoint complete, original server PID unchanged and authenticated HTTP continuously ready.",flush=True)
    # DB backup does not contain S3 blobs. Copy opaque objects separately after checkpoint.
    blobs={}
    for page in source.get_paginator("list_objects_v2").paginate(Bucket=SOURCE_BUCKET):
        for obj in page.get("Contents",[]):
            key=obj["Key"]
            raw=source.get_object(Bucket=SOURCE_BUCKET,Key=key)["Body"].read()
            blobs[key]=(raw,digest(raw))
    assert blobs
    assert any(len(raw)>0 for raw,_ in blobs.values())
    post="after-native-"+uuid.uuid4().hex
    send(post,b"after checkpoint")
    assert pid("hostei-native-source")==initial_pid
    profile_ui("post")
    stop_webmail()
    run("docker","cp","hostei-native-source:/etc/stalwart/config.json",str(ROOT/"config.json"))
    run("sudo","chown","2000:2000",str(ROOT/"config.json"))
    run("sudo","chmod","400",str(ROOT/"config.json"))
    run("docker","stop","--time","30","hostei-native-source")
    run("docker","stop","--time","10","hostei-native-source-moto")
    run("docker","rm","hostei-native-source","hostei-native-source-moto")
    run("docker","network","rm","hostei-native-source-net")
    # Fail-closed on wrong backup key, and corrupted encrypted chunk, in separate new volumes.
    native_restore("hostei-native-wrong","hostei-native-wrong-data",BACKUP,name,"wrong.key","backup key")
    corrupted=ROOT/"corrupted"
    shutil.copytree(BACKUP,corrupted)
    first=next((corrupted/name/"data").glob("*/*"))
    bytes_=first.read_bytes()
    assert bytes_
    first.write_bytes(bytes([bytes_[0]^1])+bytes_[1:])
    native_restore("hostei-native-corrupt","hostei-native-corrupt-data",corrupted,name,"backup.key","damaged")
    native_restore("hostei-native-restore-command","hostei-native-restored-data",BACKUP,name,"backup.key")
    isolated_network("hostei-native-restore-net")
    restored=s3(RESTORE_BUCKET,"hostei-native-restore-net","hostei-native-restore-moto","restore-fixture")
    for key,(raw,sha) in blobs.items():
        restored.put_object(Bucket=RESTORE_BUCKET,Key=key,Body=raw)
        assert digest(restored.get_object(Bucket=RESTORE_BUCKET,Key=key)["Body"].read())==sha
    run(*(BASE+["--name","hostei-native-restored","--network","hostei-native-restore-net"]+PORTS+
        ["-e","STALWART_RECOVERY_ADMIN=admin:bootstrap-secret",
         "-v","hostei-native-restored-data:/var/lib/stalwart",
         "-v",str(ROOT/"config.json")+":/etc/stalwart/config.json:ro",
         "-v",str(KEYS)+":/keys:ro","-v",str(BACKUP)+":/backup:ro",IMAGE]))
    repeat_until(ready,seconds=120)
    set_bucket_plan(RESTORE_BUCKET,"restore-fixture")
    restart("hostei-native-restored")
    verify_message(repeat_until(lambda:locate_message(marker)),marker,attachment)
    assert locate_message(post) is None
    start_webmail("hostei-native-restore-net","hostei-native-restored")
    profile_ui("restored")
    stop_webmail()
    send("restored-native-"+uuid.uuid4().hex,b"delivery after recovery")
    print("PASS: native encrypted RocksDB online checkpoint (metadata only), separate blob ciphertext copy, wrong key and corrupt chunk rejected, fresh volume restore plus independent Moto, attachment exact and post-point message absent, new delivery.")
    print("Local FileSystem native backup target; does not prove native S3 target, real B2, ongoing scheduled operation or production SLA.")

if __name__=="__main__":
    main()
