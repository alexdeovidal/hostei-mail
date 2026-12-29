"""Run exclusively on GitHub-hosted synthetic fixture bootstrapped on original binary."""
import base64
import json
import os
import smtplib
import subprocess
import urllib.request
import uuid

import boto3
from email.message import EmailMessage
from s3_smoke import assert_runner, repeat_until, locate_message, verify_message, HOST, PW, SENDER, RECIPIENT, BUCKET

def call(*args,**kw):
    return subprocess.run(args,check=True,timeout=180,**kw)

def http(port,path,user,password,payload=None):
    req=urllib.request.Request(f"http://127.0.0.1:{port}{path}",data=payload,
        headers={"Authorization":"Basic "+base64.b64encode((user+":"+password).encode()).decode(),
                 "Content-Type":"application/json" if payload else "text/plain"})
    with urllib.request.urlopen(req,timeout=10) as r:
        assert r.status==200
        return json.loads(r.read())

base=["docker","run","-d","--user","2000:2000","--cap-drop","ALL",
      "--security-opt","no-new-privileges","--read-only","--tmpfs","/tmp:rw,nosuid,nodev,mode=1777",
      "--sysctl","net.ipv4.ip_unprivileged_port_start=0","--network","hostei-hardening-net"]
image="hostei-stalwart:hardened-candidate"

def verify_privileges(name):
    info=json.loads(subprocess.check_output(["docker","inspect",name],text=True))[0]
    assert info["Config"]["User"]=="2000:2000"
    assert "ALL" in info["HostConfig"]["CapDrop"] and info["HostConfig"]["ReadonlyRootfs"]
    assert any("no-new-privileges" in x for x in info["HostConfig"]["SecurityOpt"])
    pid=info["State"]["Pid"]
    assert pid>0
    status=subprocess.check_output(["sudo","cat",f"/proc/{pid}/status"],text=True)
    fields=dict(line.split(":",1) for line in status.splitlines() if ":" in line)
    assert fields["Uid"].split()[1]=="2000" and fields["Gid"].split()[1]=="2000"
    assert int(fields["CapEff"].strip(),16)==0
    assert fields["NoNewPrivs"].strip()=="1"
    print("Runtime process: UID/GID 2000, CapEff=0, NoNewPrivs=1, read-only root",flush=True)

def main():
    assert_runner()
    # Fresh volumes prove bootstrap can be reached in actual distroless image.
    call(*(base+["--name","hostei-hardened-fresh","-p","127.0.0.1:18081:8080",
        "-e","STALWART_RECOVERY_ADMIN=admin:bootstrap-secret",image]))
    repeat_until(lambda:http(18081,"/jmap/session","admin","bootstrap-secret"),seconds=120)
    verify_privileges("hostei-hardened-fresh")
    call("docker","rm","-fv","hostei-hardened-fresh")
    # Original test bootstrap + S3 has completed. Reuse only fictitious volumes.
    call("docker","stop","--time","30","bulwark-it-stalwart")
    call("docker","rm","bulwark-it-stalwart")
    call(*(base+["--name","hostei-hardened-test","-p","127.0.0.1:18080:8080",
        "-p","127.0.0.1:1025:587","-p","127.0.0.1:1143:143",
        "-v","hostei-hardening-data:/var/lib/stalwart",
        "-v","hostei-hardening-config:/etc/stalwart",image]))
    repeat_until(lambda:http(18080,"/jmap/session",RECIPIENT,PW),seconds=120)
    verify_privileges("hostei-hardened-test")
    echo={"using":["urn:ietf:params:jmap:core"],"methodCalls":[["Core/echo",{"probe":"synthetic"},"c1"]]}
    response=http(18080,"/jmap/",RECIPIENT,PW,json.dumps(echo).encode())
    assert response["methodResponses"][0][0]=="Core/echo"
    assert response["methodResponses"][0][1]["probe"]=="synthetic"
    client=boto3.client("s3",endpoint_url="http://127.0.0.1:5000",region_name="us-east-1",
                        aws_access_key_id="test",aws_secret_access_key="test",
                        config=boto3.session.Config(s3={"addressing_style":"path"}))
    before=client.list_objects_v2(Bucket=BUCKET).get("KeyCount",0)
    marker="hostei-hardened-"+uuid.uuid4().hex
    attachment=os.urandom(8192)
    msg=EmailMessage()
    msg["From"],msg["To"],msg["Subject"]=SENDER,RECIPIENT,marker
    msg.set_content("Mensagem fictícia: "+marker)
    msg.add_attachment(attachment,maintype="application",subtype="octet-stream",filename="teste.bin")
    with smtplib.SMTP(HOST,1025,timeout=30) as smtp:
        smtp.login(SENDER,PW)
        assert not smtp.send_message(msg)
    verify_message(repeat_until(lambda:locate_message(marker)),marker,attachment)
    assert client.list_objects_v2(Bucket=BUCKET).get("KeyCount",0)>before
    call("docker","restart","hostei-hardened-test")
    repeat_until(lambda:http(18080,"/jmap/session",RECIPIENT,PW),seconds=120)
    verify_message(repeat_until(lambda:locate_message(marker)),marker,attachment)
    verify_privileges("hostei-hardened-test")
    print("PASS: hardened runtime fresh bootstrap endpoint, authenticated JMAP Core/echo, real SMTP + IMAP attachment, Moto S3 write and restart.")
    print("Fixture HTTP/IMAP without TLS only on loopback; no production or real B2.")

if __name__=="__main__":
    main()
