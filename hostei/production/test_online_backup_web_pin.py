#!/usr/bin/env python3
"""Synthetic offline entrypoint gate; runs as root in an isolated CI netns."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

OLD = "sha256:5494c2f1266c4a3ca07612f9dbc0ff3e2e043c534598e24581c6e05ddbb3a81c"
NEW = "sha256:eb2aea6e671888691f9f9f342cd1b82f66ccb67e75c6730c55c2bbb0e34be860"
MOTOR = "sha256:00e545de8dc8a518a3985a3f4b2217ebfef74e2778de5e6c0a29aadb44ea1aae"
script = Path(__file__).with_name("online_backup.py").resolve()
assert os.geteuid() == 0
assert len(Path("/proc/net/route").read_text().splitlines()) <= 1, "requires no network routes"
assert {line.split(":",1)[0].strip() for line in Path("/proc/net/dev").read_text().splitlines()[2:]} <= {"lo"}, "requires loopback-only network namespace"

def write(p, data, mode=0o600):
    p.write_bytes(data)
    p.chmod(mode)
    return str(p)

def snapshot(root):
    return {str(p.relative_to(root)): (p.stat().st_mode, p.stat().st_uid,
            hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None)
            for p in root.rglob("*")}

with tempfile.TemporaryDirectory(prefix="synthetic-image-pin-") as directory:
    root = Path(directory)
    active = write(root/"active-fake.json", b'{"access_key_id":"synthetic","secret_access_key":"synthetic"}')
    writer = write(root/"writer-fake.json", b'{"access_key_id":"synthetic","secret_access_key":"synthetic"}')
    token = write(root/"synthetic-token", b"API_SYNTHETIC_NO_ACCESS")
    backup_key = root/"backup-key"
    blob_key = root/"blob-key"
    for p, octet in ((backup_key, b"A"), (blob_key, b"B")):
        write(p, base64.b64encode(octet*32), 0o400)
        os.chown(p, 2000, 2000)
    custody = {}
    for kind in ("metadata", "blob"):
        cert = root/(kind+".crt")
        key = root/(kind+".key")
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes",
                        "-days","7","-subj","/CN=synthetic-"+kind,
                        "-keyout",str(key),"-out",str(cert)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        custody[kind+"_cert"] = str(cert)
        custody[kind+"_fingerprint"] = hashlib.sha256(subprocess.check_output(
            ["openssl","x509","-in",str(cert),"-outform","DER"])).hexdigest()
    for p in (root/"native",root/"scratch"):
        p.mkdir(mode=0o700)
    base = dict(
        active=dict(prefix="production/",bucket="synthetic-active",region="us-west-004",credentials_file=active),
        backup=dict(prefix="checkpoints/synthetic/",bucket="synthetic-backup",region="us-west-004",credentials_file=writer),
        retention=dict(mode="COMPLIANCE",days=30),
        image_ids=dict(motor=MOTOR,webmail=NEW),inventory_limit=10000,max_object_bytes=33554432,
        timeout_seconds=600,min_free_bytes=1,native_schedule={"@type":"Daily","hour":3,"minute":0},
        checkpoint_start_lead_seconds=120,native_mount="/backup",blob_key_mount="/run/secrets/hostei-blob.key",
        backup_key_mount="/run/secrets/hostei-backup.key",native_dir=str(root/"native"),
        scratch_dir=str(root/"scratch"),cli_token_file=token,backup_key_file=str(backup_key),blob_key_file=str(blob_key),
        custody=custody,cli_url="http://127.0.0.1:18080",backup_key_id="synthetic-backup-id",blob_key_id="synthetic-blob-id",
        version_retention_verified=True,no_purge_during_window_verified=True,
        configuration_recovery_reference="synthetic-reference", motor_container="synthetic-motor",webmail_container="synthetic-webmail",
        cli_binary="/nonexistent/synthetic-cli")
    cfg = root/"config.json"
    def gate(label, changes, expected_ok, failure=None):
        c = dict(base)
        c.update(changes)
        write(cfg,json.dumps(c).encode())
        before = snapshot(root)
        r = subprocess.run([sys.executable,"-B",str(script),"--config",str(cfg)],
                           text=True,capture_output=True,timeout=30,env=dict(os.environ,PYTHONDONTWRITEBYTECODE="1"))
        assert snapshot(root) == before, "dry-run mutated fixture"
        assert not r.stderr, label
        if expected_ok:
            assert r.returncode == 0 and "DRY RUN:" in r.stdout and "no network, no checkpoint, no upload" in r.stdout, label
        else:
            assert r.returncode == 1 and r.stdout.strip()=="BACKUP_FAILED category="+failure, label
        print("PASS",label)
    gate("exact approved Hmail image",{},True)
    gate("old Hmail pin rejected",{"image_ids":{"motor":MOTOR,"webmail":OLD}},False,"unapproved_image_ids")
    gate("unknown Hmail pin rejected",{"image_ids":{"motor":MOTOR,"webmail":"sha256:"+"f"*64}},False,"unapproved_image_ids")
    gate("unknown motor rejected",{"image_ids":{"motor":"sha256:"+"f"*64,"webmail":NEW}},False,"unapproved_image_ids")
    gate("extra image rejected",{"image_ids":{"motor":MOTOR,"webmail":NEW,"extra":NEW}},False,"unapproved_image_ids")
    gate("retention gate unchanged",{"retention":{"mode":"COMPLIANCE","days":0}},False,"retention_explicit")
    gate("active prefix gate unchanged",{"active":dict(base["active"],prefix="other/")},False,"active_prefix_must_be_production")
    gate("custody gate unchanged",{"custody":dict(custody,blob_fingerprint="0"*64)},False,"certificate_fingerprint_mismatch")
    gate("unverified consistency gate unchanged",{"version_retention_verified":False},False,"consistency_prerequisites_not_verified")
    assert not list((root/"scratch").iterdir()) and not list((root/"native").iterdir())
print("PASS 9/9 exact offline dry-run entrypoint gates")
