"""Check encryption with the pinned Community binary + Moto. Synthetic CI only."""
import base64
import imaplib
import json
import os
import smtplib
import subprocess
import uuid

from email.message import EmailMessage
from s3_smoke import (assert_runner, locate_message, verify_message, repeat_until,
                      SENDER, RECIPIENT, PW, HOST)

CONTAINER="bulwark-it-stalwart"
KEY="/tmp/hostei-ci-blob.key"
CLI=["docker","exec","-i","-e","HOME=/tmp",
     "-e","STALWART_URL=http://127.0.0.1:8080",
     "-e","STALWART_USER=admin","-e","STALWART_PASSWORD=bootstrap-secret",
     CONTAINER,"stalwart-cli"]

def cli(*args):
    return subprocess.run(CLI+list(args),check=True,text=True,capture_output=True,timeout=120).stdout

def write_key(material):
    # This randomly generated key is intentionally temporary, CI-only and never logged.
    subprocess.run(["docker","exec","-i",CONTAINER,"sh","-c","umask 077; cat > "+KEY],
                   input=base64.b64encode(material)+b"\n",check=True,timeout=30)

def restart():
    subprocess.run(["docker","restart",CONTAINER],check=True,timeout=90)

def ready():
    return subprocess.run(["docker","exec",CONTAINER,"curl","-fsS","-u",RECIPIENT+":"+PW,
         "http://127.0.0.1:8080/jmap/session"],stdout=subprocess.DEVNULL,
         stderr=subprocess.DEVNULL).returncode==0

def main():
    assert_runner()
    original=os.urandom(32)
    write_key(original)
    label="hostei-ci-encryption-"+uuid.uuid4().hex
    cli("create","SymmetricKey","--field","description="+label,
        "--field",'key={"@type":"File","filePath":"'+KEY+'"}',
        "--field","cipher=aes256Gcm")
    entries=[json.loads(line) for line in cli("query","SymmetricKey","--json").splitlines() if line.strip()]
    keys=[obj["id"] for obj in entries if obj.get("description")==label]
    assert len(keys)==1, "Chave sintética não encontrada"
    key_id=keys[0]
    cli("update","Email","--field","blobEncryptionKey="+key_id)
    cli("update","FileStorage","--field","blobEncryptionKey="+key_id)
    restart()
    repeat_until(ready)
    marker="hostei-ci-encrypted-"+uuid.uuid4().hex
    attachment=os.urandom(4096)
    msg=EmailMessage()
    msg["From"],msg["To"],msg["Subject"]=SENDER,RECIPIENT,marker
    msg.set_content("Mensagem fictícia: "+marker)
    msg.add_attachment(attachment,maintype="application",subtype="octet-stream",filename="teste.bin")
    with smtplib.SMTP(HOST,1025,timeout=30) as smtp:
        smtp.login(SENDER,PW)
        assert not smtp.send_message(msg)
    verify_message(repeat_until(lambda:locate_message(marker)),marker,attachment)
    # A distinct key must not decrypt the new message. A different key cannot
    # be substituted in real recovery: original protected key material is needed.
    try:
        write_key(os.urandom(32))
        restart()
        repeat_until(ready)
        unreadable=False
        try:
            msg=locate_message(marker)
            if msg is None:
                unreadable=True
            else:
                parts=list(msg.iter_attachments())
                unreadable=not(parts and parts[0].get_payload(decode=True)==attachment)
        except (imaplib.IMAP4.error, OSError, StopIteration, AssertionError):
            unreadable=True
        assert unreadable,"Chave errada permitiu recuperar anexo"
    finally:
        write_key(original)
        restart()
        repeat_until(ready)
    verify_message(repeat_until(lambda:locate_message(marker)),marker,attachment)
    print("PASS: mensagem/anexo com chave sintética, chave errada rejeitada, leitura recuperada com chave original.")
    print("Somente reinício com chave, não restauração criptografada em ambiente independente; sem B2 real.")

if __name__=="__main__":
    main()
