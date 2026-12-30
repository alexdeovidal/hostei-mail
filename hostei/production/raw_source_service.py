"""Source-only bounded pilot systemd launcher. Default dry-run cannot read mail,
decrypt credentials, contact network, or start a backup. Runtime remains
subject to signed scope, exact private config and separately approved gates.
"""
import argparse
import hashlib
import json
import os
import pathlib
import stat
import subprocess
import time
import zlib
from raw_b2_transport import B2,Scope,require,HEX
from raw_shard_journal import Plan,Journal,exact_json,read_private,private_dir
from raw_proof_callback import ProofClient,tls_context
from raw_source_pilot import Pilot
from raw_source_health import Guard,HealthDeadline

FIELDS={"schema","bucket","bucket_id","prefix","plan","plan_sha256","deadline","work_deadline","source_root","source_index",
        "spool","journal","writer_oaep","writer_key","writer_units","data_cert","data_pin","meta_cert","meta_pin",
        "client_cert","client_key","server_cert","client_der_pin","server_der_pin","controller_ip","port","signing_public"}

def abs_regular(p):
    require(os.path.isabs(p) and os.path.realpath(p)==p,"private_path")
    s=os.lstat(p)
    require(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600,"private_file")
    return p

def load(p,pin):
    raw=read_private(abs_regular(p))
    require(HEX.fullmatch(pin) and hashlib.sha256(raw).hexdigest()==pin,"config_pin")
    c=json.loads(raw.decode("ascii"))
    require(set(c)==FIELDS and c["schema"]==1 and
            type(c["work_deadline"]) is int and time.time()<c["work_deadline"]<=min(time.time()+1800,c["deadline"]),"config_scope")
    for k in ("plan","source_index","writer_oaep","writer_key","data_cert","meta_cert","client_cert","client_key","server_cert","signing_public"):
        abs_regular(c[k])
    for k in ("spool","journal"):
        require(os.path.isabs(c[k]) and os.path.realpath(c[k])==c[k],"private_dir")
        private_dir(c[k])
    require(os.path.isabs(c["source_root"]) and os.path.realpath(c["source_root"])==c["source_root"] and os.path.isdir(c["source_root"]),"source_root")
    for k in ("data","meta"):
        require(HEX.fullmatch(c[k+"_pin"]) and hashlib.sha256(read_private(c[k+"_cert"],65536)).hexdigest()==c[k+"_pin"],"recovery_pin")
    require(c["data_pin"]!=c["meta_pin"] and c["writer_key"]!=c["client_key"],"custody_separation")
    pval=exact_json(c["plan"])
    scope=Scope(c["bucket"],c["bucket_id"],c["prefix"],c["deadline"],pval["retention_ms"])
    plan=Plan(pval,c["plan_sha256"],scope)
    require(plan.mode=="partial_partition" and plan.p["expected_file_bytes"]<=32*1024*1024 and plan.p["expected_files"]<=72,"pilot_scope")
    pub=hashlib.sha256(read_private(c["signing_public"],65536)).hexdigest()
    require(pub==plan.p["signing_public_sha256"],"signing_pin")
    ctx=tls_context(False,c["client_cert"],c["client_key"],c["server_cert"],c["client_der_pin"],c["server_der_pin"])
    return c,plan,ctx

def writer_credentials(c):
    # Ciphertext only on disk. Secret in memory, never environment/argv/stdout.
    q=subprocess.run(["openssl","pkeyutl","-decrypt","-inkey",c["writer_key"],"-in",c["writer_oaep"],"-pkeyopt","rsa_padding_mode:oaep","-pkeyopt","rsa_oaep_md:sha256","-pkeyopt","rsa_mgf1_md:sha256"],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10)
    require(q.returncode==0 and 1<=len(q.stdout)<=318,"sealed_writer")
    d=zlib.decompressobj()
    raw=d.decompress(q.stdout,4097)
    require(len(raw)<=4096 and d.eof and not d.unused_data and not d.unconsumed_tail,"sealed_writer_size")
    x=json.loads(raw.decode("ascii"))
    require(x["bucket"]==c["bucket"] and x["bucket_id"]==c["bucket_id"] and x["prefix"]==c["prefix"] and x["role"]=="writer" and
            set(x["capabilities"])=={"listFiles","writeFiles"} and x["expirationTimestamp"]>=c["deadline"]*1000,"writer_scope")
    return {k:x[k] for k in ("key_id","application_key","expirationTimestamp")}

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--config",required=True);ap.add_argument("--sha256",required=True);ap.add_argument("--execute",action="store_true")
    a=ap.parse_args();os.umask(0o077)
    try:
        c,plan,ctx=load(a.config,a.sha256)
        if not a.execute:
            print("DRY_RUN config plan cert pins valid; no mail read, network or credential decryption");return
        require(os.geteuid()==0 and bool(os.environ.get("INVOCATION_ID")),"systemd_required")
        guard=Guard(c["writer_units"],c["work_deadline"]);guard()
        creds=writer_credentials(c)
        def gate():return HealthDeadline(600,c["work_deadline"],guard)
        def writer():return B2(creds,"writer",plan.scope,gate())
        client=ProofClient(c["controller_ip"],c["port"],plan,ctx,c["server_der_pin"],c["signing_public"])
        j=Journal(c["journal"],plan,c["signing_public"],create=not os.path.exists(os.path.join(c["journal"],"plan.json")))
        try:
            result=Pilot(plan,j,writer,client,guard,gate,c["source_root"],c["source_index"],c["spool"],c["data_cert"],c["data_pin"],c["meta_cert"],c["meta_pin"]).run()
            print(result["status"],"proofs",result["proofs"],"bytes",result["reserved_bytes"],"global_complete false",flush=True)
        finally:j.close()
    except Exception as e:
        print("SOURCE_HOLD",type(e).__name__,flush=True);raise SystemExit(2)

if __name__=="__main__":main()
