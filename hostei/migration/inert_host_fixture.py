#!/usr/bin/env python3
"""Disposable synthetic host validation; no credentials or live mail/route.
Explicitly run only as root with reviewed fixture directory and candidate pin.
Creates fake callback scripts, not real key revocation. Does not reboot.
"""
import hashlib,json,os,pathlib,re,sys,time,uuid

def put(p,raw,mode=0o600):
    if not isinstance(raw,bytes):raw=json.dumps(raw,sort_keys=True,separators=(",",":")).encode()
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    os.chmod(p,mode)
    return hashlib.sha256(raw).hexdigest()
def main():
    assert os.geteuid()==0 and len(sys.argv)==2 and os.getenv("HOSTEI_INERT_FIXTURE")=="true"
    d=pathlib.Path(sys.argv[1]);assert d.parent==pathlib.Path("/var/tmp") and re.fullmatch(r"hostei-inert-autonomy-[a-z0-9-]{8,64}",d.name) and d.resolve()==d and not d.exists()
    os.umask(0o077);d.mkdir(mode=0o700)
    w=d.name;manifest="a"*64;marker=d/"synthetic-marker";ev=d/"evidence.json"
    rb=d/"revoke";vf=d/"verify"
    # Only append one synthetic receipt marker per invocation. No network, API,
    # docker, nft, service credentials, mail path, or real policy state.
    rh=put(rb,("#!/bin/sh\nset -eu\nprintf x >> '"+str(marker)+"'\n").encode(),0o700)
    e={"window":w,"manifest_hash":manifest,"keys_revoked":True,"gateway_absent":True,"port_closed":True,"rules_removed":True,"motor_unchanged":True,"pending":1,"verified":1}
    vh=put(vf,("#!/bin/sh\nset -eu\ntest -s '"+str(marker)+"'\nprintf '%s' '"+json.dumps(e,separators=(",",":"))+"'\n").encode(),0o700)
    now=int(time.time());plan={"windowId":w,"rollbackPath":str(rb),"rollbackSha256":rh,"verifyPath":str(vf),"verifySha256":vh,"evidencePath":str(ev),"manifestHash":manifest,"maxMessages":2,"workUntil":now+15,"drainUntil":now+45,"expires":now+65}
    h=put(d/"rollback-plan.json",plan)
    boot=pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    assert re.fullmatch(r"[0-9a-f-]{36}",boot)
    a=put(d/"boot-same.json",{"originalBootId":boot,"rollbackPlan":plan})
    # A synthetic earlier ID, explicitly not proof that the physical host rebooted.
    old=str(uuid.uuid4());assert old!=boot
    b=put(d/"boot-mismatch.json",{"originalBootId":old,"rollbackPlan":plan})
    put(d/"pins.json",{"rollback":h,"same":a,"mismatch":b,"drain":plan["drainUntil"],"expire":plan["expires"]})
    print("INERT_FIXTURE_READY",w,plan["drainUntil"],plan["expires"])
if __name__=="__main__":main()
