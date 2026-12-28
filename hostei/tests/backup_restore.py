"""Cold backup/independent restore gate. ONLY GitHub-hosted disposable runners."""
import email
from email import policy
from email.message import EmailMessage
import hashlib
import imaplib
import json
import os
from pathlib import Path
import smtplib
import subprocess
import tempfile
import time
import uuid

import boto3
from s3_smoke import assert_runner, repeat_until

IMAGE = "hostei-stalwart:restore-test"
MOTO = "ghcr.io/getmoto/motoserver:5.1.18"
SENDER, RECIPIENT = "alice@example.org", "bob@example.org"
PW = "test-pass-123"
HOST = "127.0.0.1"
SOURCE = ("source", 15000, 11025, 11143, "hostei-ci-source-blobs")
RESTORE = ("restore", 15001, 12025, 12143, "hostei-ci-restored-blobs")

def run(*args, **kwargs):
    return subprocess.run(args, check=True, timeout=180, **kwargs)

def prefix(stage):
    return "hostei-dr-" + stage[0]

def synthetic_s3(stage):
    # Distinct fake credentials; Moto does not enforce IAM or demonstrate key recovery.
    return boto3.client("s3", endpoint_url=f"http://127.0.0.1:{stage[1]}",
                        region_name="us-east-1",
                        aws_access_key_id=prefix(stage), aws_secret_access_key="synthetic-" + prefix(stage),
                        config=boto3.session.Config(s3={"addressing_style": "path"}))

def prepare_stage(stage):
    p = prefix(stage)
    run("docker","network","create",p)
    run("docker","run","-d","--name",p+"-moto","--network",p,
        "--network-alias","hostei-moto","-p",f"127.0.0.1:{stage[1]}:5000",MOTO)
    repeat_until(lambda: subprocess.run(["curl","-fsS",f"http://127.0.0.1:{stage[1]}/"],
        stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode == 0)
    client = synthetic_s3(stage)
    client.create_bucket(Bucket=stage[4])
    for volume in ("data", "config"):
        run("docker","volume","create",p+"-"+volume)
    return client

def start_stage(stage):
    p = prefix(stage)
    run("docker","run","-d","--name",p+"-mail","--network",p,
        "-p",f"127.0.0.1:{stage[2]}:587","-p",f"127.0.0.1:{stage[3]}:143",
        "-v",p+"-data:/var/lib/stalwart","-v",p+"-config:/etc/stalwart",
        "-e","STALWART_RECOVERY_ADMIN=admin:bootstrap-secret",
        "-e","TEST_ACCOUNT_PASSWORD="+PW,IMAGE)
    wait_mail(stage)

def wait_mail(stage):
    repeat_until(lambda: subprocess.run(["docker","exec",prefix(stage)+"-mail",
        "curl","-fsS","-u",RECIPIENT+":"+PW,"http://127.0.0.1:8080/jmap/session"],
        stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode == 0, seconds=180)

def set_bucket(stage):
    p = prefix(stage)
    config = {"@type":"S3", "bucket":stage[4],
        "region":{"@type":"Custom","url":"http://hostei-moto:5000","region":"us-east-1"},
        "accessKeyId":{"@type":"Value","value":p},
        "secretKey":{"@type":"Value","secret":"synthetic-"+p},
        "sessionToken":{"@type":"None"}, "verifyAfterWrite":True,
        "allowInvalidCerts":False,"timeout":5000,"maxRetries":1}
    plan = {"@type":"update","object":"BlobStore","value":config}
    run("docker","exec","-i","-e","HOME=/tmp","-e","STALWART_URL=http://127.0.0.1:8080",
        "-e","STALWART_USER=admin","-e","STALWART_PASSWORD=bootstrap-secret",p+"-mail",
        "sh","-c","cat > /tmp/hostei-dr-plan.ndjson && stalwart-cli apply --file /tmp/hostei-dr-plan.ndjson --quiet && rm /tmp/hostei-dr-plan.ndjson",
        input=json.dumps(plan)+"\n",text=True)
    run("docker","restart",p+"-mail")
    wait_mail(stage)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def make_message(marker, size):
    msg = EmailMessage(policy=policy.SMTP)
    msg["From"],msg["To"],msg["Subject"] = SENDER,RECIPIENT,marker
    msg["Message-ID"] = f"<{marker}@example.org>"
    msg.set_content("Mensagem sintética: "+marker)
    attachment = os.urandom(size)
    msg.add_attachment(attachment,maintype="application",subtype="octet-stream",filename="teste.bin")
    return msg,digest(attachment)

def send(stage, marker):
    msg,expected = make_message(marker,2048)
    with smtplib.SMTP(HOST,stage[2],timeout=30) as smtp:
        smtp.login(SENDER,PW)
        assert not smtp.send_message(msg)
    return expected

def imap(stage):
    m = imaplib.IMAP4(HOST,stage[3],timeout=30)
    m.login(RECIPIENT,PW)
    return m

def search(m,marker):
    typ,data = m.uid("search",None,"HEADER","Subject",marker)
    assert typ=="OK"
    return data[0].split()

def snapshot_folder(stage,folder,marker):
    with imap(stage) as m:
        typ, count = m.select(folder,readonly=True)
        assert typ=="OK", folder
        ids=search(m,marker)
        if not ids:
            return None
        assert len(ids)==1, "Mensagem duplicada"
        typ,data=m.uid("fetch",ids[0],"(FLAGS BODY.PEEK[])")
        assert typ=="OK"
        row=next(part for part in data if isinstance(part,tuple))
        flags=sorted(f.decode() for f in imaplib.ParseFlags(row[0]) if f!=b"\\Recent")
        msg=email.message_from_bytes(row[1],policy=policy.default)
        assert msg["Subject"]==marker
        assert marker in msg.get_body(preferencelist=("plain",)).get_content()
        parts=list(msg.iter_attachments())
        assert len(parts)==1 and parts[0].get_filename()=="teste.bin"
        return {"count":int(count[0]),"flags":flags,"body_sha256":digest(row[1]),
                "attachment_sha256":digest(parts[0].get_payload(decode=True))}

def inventory(client,bucket):
    result={}
    for page in client.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents",[]):
            key=item["Key"]
            obj=client.get_object(Bucket=bucket,Key=key)
            with obj["Body"] as body:
                content=body.read()
            result[key]={"size":len(content),"sha256":digest(content)}
    return result

def check_inventory(client,bucket,expected):
    actual=inventory(client,bucket)
    if actual != expected:
        raise ValueError("Inventário de blobs incompatível: ausente, adicional ou alterado")

def backup_volumes(root):
    for volume in ("data","config"):
        p=prefix(SOURCE)
        run("docker","run","--rm","--network","none","--user","0","--entrypoint","tar",
            "--mount",f"type=volume,source={p}-{volume},target=/snapshot,readonly",
            "--mount",f"type=bind,source={root},target=/backup",IMAGE,
            "-C","/snapshot","-cf","/backup/"+volume+".tar",".")
    return {v:digest((root/(v+".tar")).read_bytes()) for v in ("data","config")}

def restore_volumes(root,expected):
    for volume,sha in expected.items():
        assert digest((root/(volume+".tar")).read_bytes())==sha
        p=prefix(RESTORE)
        run("docker","run","--rm","--network","none","--user","0","--entrypoint","tar",
            "--mount",f"type=volume,source={p}-{volume},target=/snapshot,volume-nocopy",
            "--mount",f"type=bind,source={root},target=/backup,readonly",IMAGE,
            "-C","/snapshot","-xf","/backup/"+volume+".tar")

def expect_rejection(client,bucket,manifest):
    try:
        check_inventory(client,bucket,manifest)
    except ValueError:
        return
    raise AssertionError("Inventário inconsistente foi aceito")

def main():
    assert_runner()
    marker="hostei-dr-"+uuid.uuid4().hex
    inbox_marker,archive_marker,later_marker,new_marker=(marker+s for s in ("-inbox","-archive","-later","-new"))
    started=time.monotonic()
    with tempfile.TemporaryDirectory(prefix="hostei-dr-") as tmp:
        root=Path(tmp)
        source=prepare_stage(SOURCE)
        start_stage(SOURCE)
        set_bucket(SOURCE)
        inbox_hash=send(SOURCE,inbox_marker)
        repeat_until(lambda:snapshot_folder(SOURCE,"INBOX",inbox_marker))
        archive_msg,archive_hash=make_message(archive_marker,8*1024*1024)
        with imap(SOURCE) as m:
            assert m.create("Arquivo")[0]=="OK"
            assert m.append("Arquivo",r"(\Seen \Answered)",None,archive_msg.as_bytes())[0]=="OK"
        expected={"INBOX":snapshot_folder(SOURCE,"INBOX",inbox_marker),
                  "Arquivo":snapshot_folder(SOURCE,"Arquivo",archive_marker)}
        assert expected["INBOX"]["attachment_sha256"]==inbox_hash
        assert expected["Arquivo"]["attachment_sha256"]==archive_hash
        assert set(expected["Arquivo"]["flags"]) >= {r"\Seen",r"\Answered"}
        # Stop origin writes before any metadata copies; not an online backup.
        run("docker","stop","--time","30",prefix(SOURCE)+"-mail")
        metadata=backup_volumes(root)
        checkpoint=time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime())
        manifest=inventory(source,SOURCE[4])
        assert manifest, "S3 vazio: fixture não valida armazenamento externo"
        for key,entry in manifest.items():
            blob=source.get_object(Bucket=SOURCE[4],Key=key)["Body"].read()
            assert digest(blob)==entry["sha256"]
            (root/digest(key.encode())).write_bytes(blob)
        (root/"manifest.json").write_text(json.dumps({"objects":manifest,"metadata":metadata,"checkpoint":checkpoint}))
        print("Snapshot frio UTC",checkpoint,"objetos",len(manifest),"bytes",sum(v["size"] for v in manifest.values()),flush=True)
        # A message delivered after the snapshot must not appear in the recovery.
        run("docker","start",prefix(SOURCE)+"-mail")
        wait_mail(SOURCE)
        send(SOURCE,later_marker)
        repeat_until(lambda:snapshot_folder(SOURCE,"INBOX",later_marker))
        # Destroy synthetic origin containers/network, preserving no live source path.
        run("docker","stop","--time","30",prefix(SOURCE)+"-mail")
        run("docker","rm","-f",prefix(SOURCE)+"-mail",prefix(SOURCE)+"-moto")
        run("docker","network","rm",prefix(SOURCE))
        restored=prepare_stage(RESTORE)
        assert not inventory(restored,RESTORE[4])
        restore_started=time.monotonic()
        for key,entry in manifest.items():
            content=(root/digest(key.encode())).read_bytes()
            assert digest(content)==entry["sha256"]
            restored.put_object(Bucket=RESTORE[4],Key=key,Body=content)
        check_inventory(restored,RESTORE[4],manifest)
        # Negative verification, before opening the restored server.
        one=next(iter(manifest))
        restored.put_object(Bucket=RESTORE[4],Key=one,Body=b"synthetic-corruption")
        expect_rejection(restored,RESTORE[4],manifest)
        restored.delete_object(Bucket=RESTORE[4],Key=one)
        expect_rejection(restored,RESTORE[4],manifest)
        restored.put_object(Bucket=RESTORE[4],Key=one,Body=(root/digest(one.encode())).read_bytes())
        check_inventory(restored,RESTORE[4],manifest)
        restore_volumes(root,metadata)
        start_stage(RESTORE)
        set_bucket(RESTORE)
        assert snapshot_folder(RESTORE,"INBOX",inbox_marker)==expected["INBOX"]
        assert snapshot_folder(RESTORE,"Arquivo",archive_marker)==expected["Arquivo"]
        assert snapshot_folder(RESTORE,"INBOX",later_marker) is None
        recovery_seconds=round(time.monotonic()-restore_started,2)
        new_hash=send(RESTORE,new_marker)
        verified=repeat_until(lambda:snapshot_folder(RESTORE,"INBOX",new_marker))
        assert verified["attachment_sha256"]==new_hash
        print("PASS: recuperação independente, duas pastas, flags, hashes MIME/anexos, mensagem posterior ausente, nova entrega.",flush=True)
        print("PASS: inventário rejeitou blob alterado e ausente, tempo de recuperação sintético",recovery_seconds,"s; execução total",round(time.monotonic()-started,2),"s",flush=True)

if __name__=="__main__":
    main()
