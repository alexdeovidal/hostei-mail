"""Root-local explicit entrypoint for separately approved autonomous candidate.
No default mode. All arguments are nonsecret absolute private config paths and
digests, never passwords/tokens. No listener, install, access grant or DNS.
Launch only exact pinned bundle after action-time approval.
"""
import hashlib,json,os,pathlib,re,sys
from envelope_job import private_read
from source_stream_contract import require
def pin(path,want,limit=8*1024*1024):
    p=pathlib.Path(path);require(p.is_absolute() and p.resolve()==p and type(want)==str and re.fullmatch(r"[0-9a-f]{64}",want),"absolute pin")
    require(hashlib.sha256(private_read(path,limit)).hexdigest()==want,"state pin")
def main(argv):
    require(os.geteuid()==0 and os.getenv("HOSTEI_AUTONOMOUS_APPROVED")=="true","explicit approved service")
    require(argv and argv[0] in ("source","monitor","rollback","local-revoke","local-verify"),"mode")
    mode=argv[0]
    if mode=="source":
        require(len(argv)==5,"source config/approval/manifest/digest")
        from autonomous_source_candidate import launch
        _,c,a,m,sha=argv;pin(a,sha,8192);o=launch(c,a,m)
        print(json.dumps({"status":o["status"],"transferStatus":o["transferStatus"],"verified":o["verified"],"bytes":o["bytes"],"waves":o["waves"],"errors":o["errors"]},separators=(",",":")),flush=True)
        return 0 if o["errors"]==0 else 2
    if mode=="monitor":
        require(len(argv)==3,"monitor config/digest")
        from autonomous_monitor_candidate import run
        return 0 if run(argv[1],argv[2]) else 2
    if mode=="rollback":
        require(len(argv)==4,"rollback plan/digest/window")
        from autonomous_rollback_candidate import execute
        pin(argv[1],argv[2],8192);return 0 if execute(argv[1],argv[3]) else 2
    require(len(argv)==3,"local exact state/digest")
    from autonomous_target_local_candidate import revoke_exact,verify_exact
    if mode=="local-revoke":return 0 if revoke_exact(argv[1],argv[2]) else 2
    obj=verify_exact(argv[1],argv[2]);print(json.dumps(obj,separators=(",",":")),flush=True);return 0
if __name__=="__main__":
    try:sys.exit(main(sys.argv[1:]))
    except Exception:
        print("AUTONOMOUS_REJECTED_OR_RECONCILE_REQUIRED",flush=True);sys.exit(2)
