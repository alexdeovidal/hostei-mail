"""Validate the rendered private model; never emit its secrets."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import urllib.parse

cfg=json.load(sys.stdin)
services=cfg["services"]
assert set(services)=={"stalwart","webmail"}
assert set(cfg["volumes"])=={"stalwart-config","stalwart-data","webmail-data"}
expected={"stalwart":{(18080,8080),(1587,587),(1993,993)},"webmail":{(13000,3000)}}
for name,service in services.items():
    ports=service["ports"]
    assert {(int(p["published"]),int(p["target"])) for p in ports}==expected[name]
    assert all(p["host_ip"]=="127.0.0.1" and p.get("protocol","tcp")=="tcp" for p in ports)
    assert service["pull_policy"]=="never"
    assert not service.get("privileged",False)
    assert service["logging"]["options"]=={"max-file":"5","max-size":"20m"}
    assert not any(v.get("source")=="/var/run/docker.sock" for v in service["volumes"])
mail=services["stalwart"]
web=services["webmail"]
assert "STALWART_RECOVERY_ADMIN" not in mail["environment"], "Bootstrap não deve persistir"
assert web["environment"]["APP_NAME"]=="Hostei Mail"
assert web["environment"]["ALLOW_CUSTOM_JMAP_ENDPOINT"]=="false"
assert web["environment"]["BULWARK_TELEMETRY"]=="off"
assert len(web["environment"]["SESSION_SECRET"])>=32
url=urllib.parse.urlparse(web["environment"]["JMAP_SERVER_URL"])
assert url.scheme=="https" and url.hostname and not url.username and not url.password
key=next(v for v in mail["volumes"] if v["target"]=="/run/secrets/hostei-blob.key")
assert key["read_only"] is True and key["type"]=="bind"
assert key.get("bind",{}).get("create_host_path") is False

# Read only the public image IDs from the environment file. Do not shell-source it.
def expected_id(name):
    candidates=[line.partition("=")[2].strip() for line in Path(sys.argv[1]).read_text().splitlines()
                if line.startswith(name+"=")]
    assert len(candidates)==1 and re.fullmatch(r"sha256:[0-9a-f]{64}",candidates[0]), "ID de imagem ausente"
    return candidates[0]

for name,var in (("stalwart","HOSTEI_SERVER_IMAGE_ID"),("webmail","HOSTEI_WEBMAIL_IMAGE_ID")):
    actual=subprocess.check_output(["docker","image","inspect",services[name]["image"],"--format","{{.Id}}"],text=True).strip()
    assert actual==expected_id(var),"Imagem local não corresponde ao ID aprovado"
if os.environ.get("HOSTEI_TEST_FIXTURE")!="1":
    blob=Path(key["source"])
    props=blob.stat()
    assert stat.S_ISREG(props.st_mode) and not stat.S_ISLNK(blob.lstat().st_mode)
    assert props.st_uid==2000 and stat.S_IMODE(props.st_mode)==0o400, "Chave deve ser 0400 e uid 2000"
print("OK: modelo privado, imagens locais e opções de segurança estruturais verificados.")
