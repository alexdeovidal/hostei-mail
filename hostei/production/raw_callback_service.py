"""Controller-only callback launcher. Default is inert dry-run.
Exact private config and boot-scoped armed marker required for --execute.
No master key, no write-capable B2 credential, no shell requests.
"""
import argparse
import hashlib
import ipaddress
import json
import os
import pathlib
import stat
import subprocess
import sys
import time
from raw_b2_transport import B2, Deadline, Scope, Hold, require, HEX
from raw_shard_journal import Plan, ReaderJournal, exact_json, read_private, digest, private_dir
from raw_proof_callback import ProofServer,tls_context

FIELDS={"schema","listen_ip","source_ip","port","bucket","bucket_id","prefix","plan","plan_sha256",
        "server_cert","server_key","client_cert","server_der_pin","client_der_pin",
        "reader_cms","reader_recipient_cert","reader_recipient_key",
        "signing_pub","signing_key","reader_journal","closure_directory","armed_marker","rollback_timer","deadline"}


def file(path):
    p=pathlib.Path(path)
    require(p.is_absolute() and str(p.resolve())==str(p) and p.is_file() and not p.is_symlink(),"file_path")
    s=p.stat();require(s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1,"file_mode")
    return str(p)


def load(path,pin):
    raw=read_private(file(path))
    require(HEX.fullmatch(pin) and hashlib.sha256(raw).hexdigest()==pin,"config_pin")
    c=json.loads(raw.decode("ascii"))
    require(set(c)==FIELDS and c["schema"]==1,"config_schema")
    a=ipaddress.IPv4Address(c["listen_ip"]);b=ipaddress.IPv4Address(c["source_ip"])
    require(a.is_global and b.is_global and a!=b and type(c["port"]) is int and 1024<=c["port"]<=65535,"ip_scope")
    require(type(c["deadline"]) is int and time.time()<c["deadline"]<=time.time()+172800,"deadline")
    for k in ("plan","server_cert","server_key","client_cert","reader_cms","reader_recipient_cert","reader_recipient_key","signing_pub","signing_key"):
        file(c[k])
    require(c["reader_recipient_key"]!=c["signing_key"] and c["server_key"] not in (c["reader_recipient_key"],c["signing_key"]),"private_key_separation")
    private_dir(c["closure_directory"])
    require(os.path.isabs(c["closure_directory"]) and os.path.realpath(c["closure_directory"])==c["closure_directory"],"closure_directory")
    plan_value=exact_json(c["plan"])
    scope=Scope(c["bucket"],c["bucket_id"],c["prefix"],c["deadline"],plan_value["retention_ms"])
    plan=Plan(plan_value,c["plan_sha256"],scope)
    ctx=tls_context(True,c["server_cert"],c["server_key"],c["client_cert"],c["server_der_pin"],c["client_der_pin"])
    require(hashlib.sha256(read_private(c["signing_pub"],65536)).hexdigest()==plan.p["signing_public_sha256"],"signing_pin")
    return c,plan,ctx


def validate_arm(c,pin):
    marker=exact_json(file(c["armed_marker"]))
    require(set(marker)=={"schema","config_sha256","boot_id","deadline","source_ip","listen_ip","port"} and marker["schema"]==1 and
            marker["config_sha256"]==pin and marker["boot_id"]==pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip() and
            marker["deadline"]==c["deadline"] and marker["source_ip"]==c["source_ip"] and
            marker["listen_ip"]==c["listen_ip"] and marker["port"]==c["port"] and
            time.time()<c["deadline"],"boot_arm")
    require(isinstance(c["rollback_timer"],str) and c["rollback_timer"].startswith("hostei-raw-proof-") and c["rollback_timer"].endswith(".timer"),"timer_name")
    r=subprocess.run(["systemctl","is-active",c["rollback_timer"]],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=5)
    require(r.returncode==0 and r.stdout.strip()==b"active","rollback_not_armed")


def credential(c):
    q=subprocess.run(["openssl","cms","-decrypt","-inform","DER","-in",c["reader_cms"],"-recip",c["reader_recipient_cert"],"-inkey",c["reader_recipient_key"]],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10)
    require(q.returncode==0 and len(q.stdout)<=65536,"sealed_reader")
    x=json.loads(q.stdout)
    require(x["bucket"]==c["bucket"] and x["bucket_id"]==c["bucket_id"] and x["prefix"]==c["prefix"] and x["role"]=="reader" and
            set(x["capabilities"])=={"listFiles","readFiles","readFileRetentions"} and x["expirationTimestamp"]>=c["deadline"]*1000,"reader_scope")
    return {k:x[k] for k in ("key_id","application_key","expirationTimestamp")}


def main():
    p=argparse.ArgumentParser();p.add_argument("--config",required=True);p.add_argument("--sha256",required=True);p.add_argument("--execute",action="store_true")
    a=p.parse_args();os.umask(0o077)
    try:
        c,plan,ctx=load(a.config,a.sha256)
        if not a.execute:
            print("DRY_RUN config plan cert pins valid; no bind, network or credential decryption");return
        require(os.geteuid()==0 and bool(os.environ.get("INVOCATION_ID")),"systemd_required")
        validate_arm(c,a.sha256)
        # Reader only; no plaintext credentials leave process RAM.
        creds=credential(c)
        j=ReaderJournal(c["reader_journal"],plan,c["signing_pub"],c["signing_key"])
        def factory():
            validate_arm(c,a.sha256)
            return B2(creds,"reader",plan.scope,Deadline(600,c["deadline"]))
        srv=ProofServer((c["listen_ip"],c["port"]),c["source_ip"],plan,ctx,c["client_der_pin"],j,factory,c["closure_directory"])
        print("CALLBACK_RUNNING",flush=True)
        try:srv.serve_bounded()
        finally:srv.server_close();j.close()
        print("CALLBACK_EXPIRED",flush=True)
    except Exception as e:
        print("CALLBACK_HOLD",type(e).__name__,flush=True);raise SystemExit(2)

if __name__=="__main__":main()
