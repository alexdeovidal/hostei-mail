"""Teste de integração exclusivamente no runner descartável do GitHub.
Não aceita endereços, portas, buckets ou credenciais de produção.
"""
import email
from email import policy
from email.message import EmailMessage
import imaplib
import json
import os
import smtplib
import subprocess
import sys
import time
import uuid

BUCKET = "hostei-ci-blobs"
HOST = "127.0.0.1"
PW = "test-pass-123"
SENDER = "alice@example.org"
RECIPIENT = "bob@example.org"

def assert_runner():
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise SystemExit("Este teste só pode rodar no runner hospedado descartável.")

def locate_message(marker):
    with imaplib.IMAP4(HOST, 1143, timeout=10) as m:
        m.login(RECIPIENT, PW)
        assert m.select("INBOX", readonly=True)[0] == "OK"
        typ, ids = m.uid("search", None, "HEADER", "Subject", marker)
        assert typ == "OK"
        if not ids[0]:
            return None
        uid = ids[0].split()[-1]
        typ, data = m.uid("fetch", uid, "(BODY.PEEK[])")
        assert typ == "OK"
        raw = next(part[1] for part in data if isinstance(part, tuple))
        return email.message_from_bytes(raw, policy=policy.default)

def verify_message(msg, marker, attachment):
    assert msg is not None, "Mensagem não localizada"
    assert msg["Subject"] == marker
    assert marker in msg.get_body(preferencelist=("plain",)).get_content()
    parts = list(msg.iter_attachments())
    assert len(parts) == 1
    assert parts[0].get_filename() == "teste.bin"
    assert parts[0].get_payload(decode=True) == attachment

def repeat_until(fn, seconds=90):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            result = fn()
            if result:
                return result
        except (OSError, imaplib.IMAP4.error) as exc:
            print("Aguardando serviço:", type(exc).__name__, flush=True)
        time.sleep(2)
    raise RuntimeError("Tempo limite na homologação")

def main():
    assert_runner()
    import boto3
    client = boto3.client("s3", endpoint_url="http://127.0.0.1:5000",
                          region_name="us-east-1", aws_access_key_id="test",
                          aws_secret_access_key="test",
                          config=boto3.session.Config(s3={"addressing_style": "path"}))
    client.create_bucket(Bucket=BUCKET)
    # Moto fornece uma API S3 simulada; não comprova autenticação nem durabilidade B2.
    config = {"@type": "S3", "bucket": BUCKET,
              "region": {"@type":"Custom","url":"http://hostei-moto:5000","region":"us-east-1"},
              "accessKeyId": {"@type":"Value","value":"test"},
              "secretKey": {"@type":"Value","secret":"test"},
              "sessionToken": {"@type":"None"}, "verifyAfterWrite":True,
              "allowInvalidCerts":False, "timeout":5000, "maxRetries":1}
    plan = {"@type":"update","object":"BlobStore","value":config}
    # Nomes/credenciais abaixo pertencem somente à instalação upstream de teste.
    # O usuário stalwart não possui HOME gravável; replicar o HOME=/tmp do
    # entrypoint de integração para o cache do schema (docker exec não herda
    # exports do processo PID 1). Não alterar usuário nem permissões do serviço.
    docker = ["docker", "exec", "-i", "-e", "HOME=/tmp", "-e", "STALWART_URL=http://127.0.0.1:8080",
              "-e", "STALWART_USER=admin", "-e", "STALWART_PASSWORD=bootstrap-secret",
              "bulwark-it-stalwart"]
    subprocess.run(docker + ["sh","-c","cat > /tmp/hostei-s3-plan.ndjson && stalwart-cli apply --file /tmp/hostei-s3-plan.ndjson --quiet && rm /tmp/hostei-s3-plan.ndjson"],
                   input=json.dumps(plan)+"\n", text=True, check=True, timeout=120)
    subprocess.run(["docker","restart","bulwark-it-stalwart"], check=True, timeout=120)
    repeat_until(lambda: subprocess.run(["docker","exec","bulwark-it-stalwart","curl","-fsS","-u",f"{RECIPIENT}:{PW}","http://127.0.0.1:8080/jmap/session"], stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode == 0)
    marker = "hostei-ci-" + uuid.uuid4().hex
    attachment = os.urandom(2048)
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = SENDER, RECIPIENT, marker
    msg.set_content("Mensagem fictícia: " + marker)
    msg.add_attachment(attachment, maintype="application", subtype="octet-stream", filename="teste.bin")
    before = client.list_objects_v2(Bucket=BUCKET).get("KeyCount", 0)
    with smtplib.SMTP(HOST, 1025, timeout=30) as smtp:
        smtp.login(SENDER, PW)
        assert not smtp.send_message(msg)
    verify_message(repeat_until(lambda: locate_message(marker)), marker, attachment)
    after = client.list_objects_v2(Bucket=BUCKET).get("KeyCount", 0)
    assert after > before, "Nenhum novo objeto foi escrito no S3 simulado"
    print("SMTP, IMAP, anexo e escrita em S3 simulada validados")
    subprocess.run(["docker","restart","bulwark-it-stalwart"], check=True, timeout=120)
    verify_message(repeat_until(lambda: locate_message(marker)), marker, attachment)
    print("Mensagem e anexo legíveis após reinício; isto não é teste de restauração de backup.")

if __name__ == "__main__":
    main()
