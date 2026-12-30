"""Fail-closed rollback for one explicitly authorized UFW callback rule.
No default action. Called by persistent systemd timer after expiry; emergency
execution requires exact operator-provided --emergency. Never reload UFW or
remove a rule by number. Keep grant/receipt evidence.
"""
import argparse
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import shlex
import stat
import subprocess
import time
from raw_shard_journal import canonical,read_private,write_once
from raw_b2_transport import require,HEX

FIELDS={"schema","source_ip","listen_ip","port","deadline","service","timer","comment","armed_marker","config_sha256"}
def validate(c):
    require(set(c)==FIELDS and c["schema"]==1,"grant_schema")
    a=ipaddress.IPv4Address(c["source_ip"]);b=ipaddress.IPv4Address(c["listen_ip"])
    require(a.is_global and b.is_global and a!=b and 1024<=c["port"]<=65535,"scope")
    require(type(c["deadline"]) is int and c["deadline"]>0 and HEX.fullmatch(c["config_sha256"]),"deadline")
    require(re.fullmatch(r"hostei-raw-proof-[a-z0-9-]{1,40}\.service",c["service"]) and
            re.fullmatch(r"hostei-raw-proof-[a-z0-9-]{1,40}-rollback\.timer",c["timer"]) and
            re.fullmatch(r"hostei-raw-proof-[a-f0-9]{16,32}",c["comment"]),"names")
    p=pathlib.Path(c["armed_marker"]);require(p.is_absolute() and str(p).startswith("/run/hostei-raw-proof-") and p.name=="armed.json","marker_path")
    return c

def matching_rules(text,c):
    """Only exact job-tagged directive. Refuse a suspicious tag mismatch.
    UFW `show added` is canonical command syntax, not a numbered index.
    """
    result=[]
    for line in text.splitlines():
        try:t=shlex.split(line)
        except Exception:raise ValueError("rule_parse")
        exact=False
        if t and t[0]=="ufw" and all(k in t for k in ("allow","from","to","port","proto")):
            exact=(t[t.index("from")+1] in (c["source_ip"],c["source_ip"]+"/32") and t[t.index("to")+1]==c["listen_ip"] and t[t.index("port")+1]==str(c["port"]) and t[t.index("proto")+1]=="tcp")
        if not exact and c["comment"] not in line:continue
        require(exact and t and t[0]=="ufw" and "allow" in t and "comment" in t and
                t[t.index("comment")+1]==c["comment"] and
                t[t.index("from")+1] in (c["source_ip"],c["source_ip"]+"/32") and
                t[t.index("to")+1]==c["listen_ip"] and t[t.index("port")+1]==str(c["port"]) and
                t[t.index("proto")+1]=="tcp" and not set(t).intersection({"route","out","deny","reject","limit"}),"tag_scope")
        result.append(line)
    require(len(result)<=1,"duplicate_tag")
    return result

def call(args,timeout=20):
    r=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,text=True)
    return r.returncode,r.stdout

def main():
    p=argparse.ArgumentParser();p.add_argument("--grant",required=True);p.add_argument("--sha256",required=True);p.add_argument("--execute",action="store_true");p.add_argument("--emergency",action="store_true")
    a=p.parse_args()
    try:
        os.umask(0o077);raw=read_private(a.grant)
        require(hashlib.sha256(raw).hexdigest()==a.sha256,"grant_pin")
        c=validate(json.loads(raw.decode("ascii")))
        if not a.execute:
            print("ROLLBACK_DRY_RUN exact scope validated; no service or firewall change");return
        require(os.geteuid()==0 and (a.emergency or time.time()>=c["deadline"]),"rollback_not_due")
        rc,_=call(["systemctl","stop",c["service"]]);require(rc==0,"stop_failed")
        rc,out=call(["systemctl","is-active",c["service"]]);require(rc!=0 and out.strip() in ("inactive","failed","unknown"),"listener_service_active")
        rc,added=call(["ufw","show","added"]);require(rc==0,"ufw_read")
        matches=matching_rules(added,c)
        if matches:
            # Exact source/destination/port/protocol; prior preflight must prove
            # no preexisting exact rule. Never delete by mutable rule index.
            rc,_=call(["ufw","--force","delete","allow","from",c["source_ip"]+"/32","to",c["listen_ip"],"port",str(c["port"]),"proto","tcp"])
            require(rc==0,"ufw_delete_failed")
        rc,recheck=call(["ufw","show","added"]);require(rc==0 and not matching_rules(recheck,c),"rule_remains")
        rc,listeners=call(["ss","-Hlnpt","sport", "=" ,":"+str(c["port"])])
        require(rc==0 and not listeners.strip(),"listener_remains")
        marker=pathlib.Path(c["armed_marker"])
        if marker.exists():
            m=json.loads(read_private(str(marker)).decode("ascii"))
            require(m.get("config_sha256")==c["config_sha256"] and m.get("deadline")==c["deadline"],"marker_mismatch")
            marker.unlink()
        out=pathlib.Path(a.grant).with_name("rollback-receipt-"+str(int(time.time()))+".json")
        write_once(str(out),canonical({"schema":1,"service_stopped":True,"job_rule_absent":True,"listener_absent":True,"utc":int(time.time())}))
        print("ROLLBACK_PASS",flush=True)
    except Exception as e:print("ROLLBACK_HOLD",type(e).__name__,flush=True);raise SystemExit(2)
if __name__=="__main__":main()
