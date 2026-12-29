"""Docker-only synthetic activation tests: no live provider, network or account.
Invoke from the exact real loopback fixture after the root-owned policy writer.
"""
import json,os,pathlib,subprocess
from jmap_stream_ci import check

def install_policy(root,source):
    subprocess.run(["sudo","-n","install","-d","-m","0755","-o","root","-g","root",str(root)],check=True)
    subprocess.run(["sudo","-n","install","-m","0444","-o","root","-g","root",str(source),str(root/"policy.json")],check=True)

def activation_probes(p,good_policy,status_dir,root,image):
    check(os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("RUNNER_ENVIRONMENT")=="github-hosted","fixture only")
    from storage_policy import activation_requested
    check(not activation_requested({}),"default V4 storage mode changed")
    for env in ({"HOSTEI_STORAGE_GUARD":"TRUE"},
                {"HOSTEI_STORAGE_GUARD_LAB":"true"},
                {"HOSTEI_STORAGE_GUARD":"true","HOSTEI_MEMORY_GUARD":"true"}):
        try:activation_requested(env)
        except ValueError:pass
        else:raise RuntimeError("unsafe activation mode accepted")
    check(activation_requested({"HOSTEI_STORAGE_GUARD":"true","HOSTEI_MEMORY_GUARD":"true","HOSTEI_WINDOW_HEALTH":"true"}),"explicit candidate activation")
    conf=json.loads((p/"config.json").read_text())
    policy=json.loads((good_policy/"policy.json").read_text())
    variants=[]
    for slug,change in (("wrong-config",{"configSha256":"0"*64}),
                        ("wrong-deadline",{"deadlineNs":policy["deadlineNs"]+1}),
                        ("wrong-window",{"windowId":"synthetic-wrong-window"})):
        source=p/("policy-"+slug+".json")
        source.write_text(json.dumps({**policy,**change}))
        d=root/slug;install_policy(d,source);variants.append((slug,d,"ro",status_dir,"ro"))
    # Root-owned but writable policy must fail, even in a read-only bind mount.
    writable=root/"writable-policy";install_policy(writable,p/"storage-policy.json")
    subprocess.run(["sudo","-n","chmod","0644",str(writable/"policy.json")],check=True)
    variants.append(("writable-policy",writable,"ro",status_dir,"ro"))
    empty=root/"missing-policy"
    subprocess.run(["sudo","-n","install","-d","-m","0755","-o","root","-g","root",str(empty)],check=True)
    variants.append(("missing-policy",empty,"ro",status_dir,"ro"))
    linked=root/"linked-policy";install_policy(linked,p/"storage-policy.json")
    subprocess.run(["sudo","-n","mv",str(linked/"policy.json"),str(linked/"other.json")],check=True)
    subprocess.run(["sudo","-n","ln","-s","other.json",str(linked/"policy.json")],check=True)
    variants.append(("symlink-policy",linked,"ro",status_dir,"ro"))
    variants.extend([("rw-policy-mount",good_policy,"rw",status_dir,"ro"),
                     ("rw-status-mount",good_policy,"ro",status_dir,"rw"),
                     ("positive",good_policy,"ro",status_dir,"ro")])
    script=("import json; print('ACTIVATION_PROBE_STARTED',flush=True); "
            "from storage_policy import activate; "
            "activate(json.load(open('/fixture/config.json'))); "
            "print('ACTIVATION_POLICY_ACCEPTED',flush=True)")
    for label,d,mode,sdir,smode in variants:
        result=subprocess.run(["docker","run","--rm","--network","none","--user","2000:2000","--read-only",
            "--cap-drop","ALL","--security-opt","no-new-privileges","--memory","256m",
            "-v",str(p/"config.json")+":/fixture/config.json:ro",
            "-v",str(pathlib.Path(__file__).with_name("storage_policy.py").resolve())+":/storage_policy.py:ro",
            "-v",str(pathlib.Path(__file__).with_name("autonomous_storage_guard.py").resolve())+":/autonomous_storage_guard.py:ro",
            "-v",str(d)+":/run/migration-storage-policy:"+mode,
            "-v",str(sdir)+":/run/migration-storage:"+smode,
            image,"python","-B","-c",script],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
        check(b"ACTIVATION_PROBE_STARTED" in result.stdout,"activation fixture failed to start")
        if label=="positive":
            check(result.returncode==0 and b"ACTIVATION_POLICY_ACCEPTED" in result.stdout,"strict activation positive")
        else:
            check(result.returncode!=0 and b"ACTIVATION_POLICY_ACCEPTED" not in result.stdout,"activation negative accepted")
            check(any(x in result.stderr for x in (b"storage gate rejected",b"invalid_or_stale_storage_status",b"FileNotFoundError",b"Too many levels of symbolic links")),"unexpected negative")
        print("SYNTHETIC_STORAGE_POLICY",label,"ACCEPTED" if label=="positive" else "REJECTED",flush=True)

def cleanup_policy(root):
    # Only fixed local synthetic namespaces created above; no traversal/provider deletion.
    for leaf in ("policy","wrong-config","wrong-deadline","wrong-window","writable-policy","missing-policy","linked-policy"):
        d=root/leaf
        if d.exists():
            for f in ("policy.json","other.json"):
                subprocess.run(["sudo","-n","rm","-f",str(d/f)],check=True)
            subprocess.run(["sudo","-n","rmdir",str(d)],check=True)
