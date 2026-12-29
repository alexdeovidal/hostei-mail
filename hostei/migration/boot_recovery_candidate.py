"""Boot mismatch emergency rollback candidate. No default deploy, no restart.
Only a different actual Linux boot ID can authorize early scoped cleanup.
Normal deadline/TTL callback remains independently armed. No broad rollback.
"""
import hashlib,json,os,pathlib,re,subprocess,sys
from envelope_job import private_read
from source_stream_contract import require
from autonomous_rollback_candidate import pinned_script,verify_bounded,atomic_evidence

UUID=r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
FIELDS={"windowId","rollbackPath","rollbackSha256","verifyPath","verifySha256","evidencePath","manifestHash","maxMessages","workUntil","drainUntil","expires"}
READBACK={"window","keys_revoked","gateway_absent","port_closed","rules_removed","motor_unchanged","pending","verified","manifest_hash"}

def current_boot():
    raw=pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    require(re.fullmatch(UUID,raw),"Linux boot identity")
    return raw

def execute_candidate(plan_path,want,read_boot=current_boot):
    """read_boot test injection only; CLI fixes current_boot unconditionally."""
    require(re.fullmatch(r"[0-9a-f]{64}",want),"plan pin")
    raw=private_read(plan_path,16384);require(hashlib.sha256(raw).hexdigest()==want,"plan changed")
    b=json.loads(raw);require(set(b)=={"originalBootId","rollbackPlan"},"boot plan shape")
    require(type(b["originalBootId"])==str and re.fullmatch(UUID,b["originalBootId"]),"original boot")
    p=b["rollbackPlan"];require(type(p)==dict and set(p)==FIELDS,"rollback scope")
    require(re.fullmatch(r"[A-Za-z0-9_-]{16,128}",p["windowId"]) and re.fullmatch(r"[0-9a-f]{64}",p["manifestHash"]) and type(p["maxMessages"])==int and 0<p["maxMessages"]<=10000,"manifest cap")
    require(all(type(p[x])==int for x in ("workUntil","drainUntil","expires")) and p["workUntil"]<p["drainUntil"]<p["expires"] and p["drainUntil"]-p["workUntil"]<=900 and p["expires"]-p["drainUntil"]<=1800,"deadline policy")
    observed=read_boot();require(type(observed)==str and re.fullmatch(UUID,observed),"observed boot")
    if observed==b["originalBootId"]:return "SAME_BOOT_NOOP"
    # Boot identity differs; close only resources in original pinned window.
    rollback=pinned_script(p["rollbackPath"],p["rollbackSha256"]);verify=pinned_script(p["verifyPath"],p["verifySha256"]);require(rollback!=verify,"independent verify")
    env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C"}
    try:
        q=subprocess.run([rollback],env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=120,check=False)
        require(q.returncode==0,"scope rollback failed")
        pinned_script(p["verifyPath"],p["verifySha256"])
        e=json.loads(verify_bounded(verify,env));require(type(e)==dict and set(e)==READBACK and e["window"]==p["windowId"] and e["manifest_hash"]==p["manifestHash"],"exact readback")
        require(all(e[x] is True for x in ("keys_revoked","gateway_absent","port_closed","rules_removed","motor_unchanged")) and type(e["pending"])==type(e["verified"])==int and min(e["pending"],e["verified"])>=0 and e["pending"]+e["verified"]<=p["maxMessages"],"revoke unconfirmed")
        atomic_evidence(p["evidencePath"],e);return "BOOT_REVOKED_VERIFIED"
    except Exception:return "BOOT_REVOKE_UNCONFIRMED"

if __name__=="__main__":
    try:
        require(os.geteuid()==0 and os.getenv("HOSTEI_AUTONOMOUS_APPROVED")=="true" and len(sys.argv)==3,"root explicit scope")
        result=execute_candidate(sys.argv[1],sys.argv[2],current_boot)
        print(result,flush=True);sys.exit(0 if result!="BOOT_REVOKE_UNCONFIRMED" else 2)
    except Exception:
        print("BOOT_REVOKE_REJECTED",flush=True);sys.exit(2)
