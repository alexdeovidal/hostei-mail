#!/usr/bin/env python3
"""Local read-only preflight; prints no env/credential values."""
import json,os,stat,sys,subprocess,re
from pathlib import Path
from urllib.parse import urlparse
from online_backup import MOTOR_ID,WEB_ID
def main():
    assert os.geteuid()==0
    env=Path(sys.argv[1]).resolve(strict=True)
    st=env.stat()
    assert st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o600
    here=Path(__file__).resolve().parent
    assert not env.is_relative_to(here.parent.parent)
    cfg=json.loads(subprocess.check_output(["docker","compose","--env-file",str(env),"-f",str(here/"compose.production.yml"),"config","--format","json"],stderr=subprocess.PIPE))
    assert set(cfg["services"])=={"stalwart","webmail"}
    expected={"stalwart":MOTOR_ID,"webmail":WEB_ID}
    for name,id_ in expected.items():
        x=cfg["services"][name]
        assert x["pull_policy"]=="never" and "ALL" in x["cap_drop"] and not x.get("privileged",False)
        assert all(p["host_ip"]=="127.0.0.1" for p in x["ports"])
        actual=subprocess.check_output(["docker","image","inspect",x["image"],"--format","{{.Id}}"],text=True).strip()
        assert actual==id_
    motor=cfg["services"]["stalwart"]
    assert motor["user"]=="2000:2000" and motor["read_only"] and "no-new-privileges:true" in motor["security_opt"]
    assert set(motor["environment"])=={"B2_APP_KEY_ID","B2_APP_KEY"}
    for target in ("/run/secrets/hostei-blob.key","/run/secrets/hostei-backup.key"):
        v=next(x for x in motor["volumes"] if x["target"]==target)
        p=Path(v["source"]); st=p.lstat()
        assert stat.S_ISREG(st.st_mode) and st.st_uid==2000 and stat.S_IMODE(st.st_mode)==0o400
        assert v["read_only"] and not v["bind"]["create_host_path"]
    w=cfg["services"]["webmail"]
    assert w["user"]=="1001:0" and w["environment"]["ALLOW_CUSTOM_JMAP_ENDPOINT"]=="false"
    assert len(w["environment"]["SESSION_SECRET"])>=32
    u=urlparse(w["environment"]["JMAP_SERVER_URL"]);assert u.scheme=="https" and u.hostname and not u.username and not u.password
    print("Preflight local OK: image IDs, loopback, nonroot, mounts/secret permissions. No service started.")
if __name__=="__main__":
    try: main()
    except Exception: print("PREFLIGHT_FAILED (redacted)");raise SystemExit(1)
