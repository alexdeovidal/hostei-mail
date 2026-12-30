"""Candidate source process; no CLI/automatic deployment. Invoke only after
exact action-time approval, independently armed target rollback, qualified
gateway storage guard, and private pinned config/manifest. Data stay on server.
This file is a candidate; full real gateway/timer integration still required.
"""
import functools,hashlib,json,time,pathlib,re,subprocess
from source_stream_contract import require
from envelope_job import private_read
from window_root_adapter import load,RootLane,stop_marker
from automated_window import LeafPinnedV2,BoundaryHealth,base_copy,private_digest
from window_health import verify_health
from autonomous_lifecycle_lab import Policy,canonical
from autonomous_manifest_lab import SourceLoadGate
from autonomous_composed_lab import compose

def read_linux_sample(snapshot=lambda p:pathlib.Path(p).read_text(),sleep=time.sleep,clock=time.time,service=None):
    """Bounded root-local aggregate sample, no paths from requests. Caller must
    run only on exact authorized source; no service change."""
    def counters():
        first=snapshot("/proc/stat").splitlines()[0].split()
        require(first[0]=="cpu" and len(first)>=9,"cpu counters")
        vals=list(map(int,first[1:9]));vm={x.split()[0]:int(x.split()[1]) for x in snapshot("/proc/vmstat").splitlines() if x.split()[0] in ("pswpin","pswpout")}
        require(set(vm)=={"pswpin","pswpout"},"swap IO")
        return sum(vals),vals[4],sum(vm.values())
    before=counters();sleep(1);after=counters();delta=tuple(b-a for a,b in zip(before,after))
    require(delta[0]>0 and 0<=delta[1]<=delta[0] and delta[2]>=0,"counter reset")
    mem=[x.split() for x in snapshot("/proc/meminfo").splitlines() if x.startswith("MemAvailable:")];require(len(mem)==1 and len(mem[0])==3 and mem[0][2]=="kB","memory")
    cpus=sum(1 for x in snapshot("/proc/stat").splitlines() if re.match(r"^cpu[0-9]+ ",x));require(cpus>0,"CPU topology")
    loadavg=float(snapshot("/proc/loadavg").split()[0])
    if service is None:
        def service(name):
            require(name in ("postfix","dovecot"),"fixed service")
            p=subprocess.run(["/usr/bin/systemctl","is-active",name],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=5,check=False)
            return p.returncode==0 and p.stdout.strip()==b"active"
    return {"sampledAt":clock(),"availableMiB":int(mem[0][1])//1024,"loadPerCPU":loadavg/cpus,"ioWaitPct":100*delta[1]/delta[0],"swapIO":delta[2],"postfixActive":service("postfix"),"dovecotActive":service("dovecot")}

def load_approval(c,config_path,approval_path,manifest_path):
    """No default cap; approval document pins exact private bytes and IDs."""
    a=json.loads(private_read(approval_path,8192));require(set(a)=={"windowId","leafSha256","maxMessages","maxBytes","manifestFileSha256","configSha256","indexSha256","originalJournalSha256","loadPolicy"},"approval shape")
    for k in ("leafSha256","manifestFileSha256","configSha256","indexSha256","originalJournalSha256"):
        require(type(a[k])==str and re.fullmatch(r"[0-9a-f]{64}",a[k]),"digest")
    require(a["windowId"]==c["windowId"] and hashlib.sha256(private_read(config_path)).hexdigest()==a["configSha256"],"config pin")
    raw=private_read(manifest_path,8*1024*1024);require(hashlib.sha256(raw).hexdigest()==a["manifestFileSha256"],"private manifest pin")
    m=json.loads(raw);require(type(m)==dict and set(m)=={"windowId","lanes"} and m["windowId"]==c["windowId"] and type(m["lanes"])==list and len(m["lanes"])==2,"manifest identity")
    account_digests=tuple(hashlib.sha256(l["accountId"].encode()).hexdigest() for l in c["lanes"])
    require([l["accountDigest"] for l in m["lanes"]]==list(account_digests),"exact two account order")
    combined=[]
    for lane in m["lanes"]:
        require(set(lane)=={"accountDigest","rows"} and type(lane["rows"])==list,"manifest lane")
        for x in lane["rows"]:
            require(set(x)=={"id","bytes","rowSha256"},"manifest row")
            combined.append({"account":lane["accountDigest"],"ref":hashlib.sha256(canonical([x["id"],x["rowSha256"]])).hexdigest(),"bytes":x["bytes"]})
    p=Policy(c["windowId"],hashlib.sha256(canonical(combined)).hexdigest(),account_digests,a["maxMessages"],a["maxBytes"],int(c["workUntil"]),int(c["drainUntil"]),int(c["expires"]))
    require(p.work_until==c["workUntil"] and p.drain_until==c["drainUntil"] and p.expires==c["expires"],"integer deadlines")
    p.check(time.time())
    require(type(a["loadPolicy"])==dict and set(a["loadPolicy"])=={"minAvailableMiB","maxLoadPerCPU","maxIOWaitPct"},"load policy")
    return a,m,p

def launch(config_path,approval_path,manifest_path):
    """Explicit operator invocation, no default executable. No new credential,
    no DNS/source mutation except protected copied journal/checkpoints."""
    c=load(config_path);a,m,p=load_approval(c,config_path,approval_path,manifest_path)
    parent,original_digest=base_copy(c);require(original_digest.hex()==a["originalJournalSha256"] and private_digest(c["index"]).hex()==a["indexSha256"],"source immutable pins")
    factory=functools.partial(LeafPinnedV2,leaf_sha=a["leafSha256"])
    monitors=[]
    for lane in c["lanes"]:
        t=json.loads(private_read(lane["tokenFile"],4096));require(set(t)=={"id","secret"} and t["id"]==lane["accountId"],"exact account credential")
        client=factory(c["hostname"],c["port"],c["peer"],c["ca"],t["id"],t["secret"]);monitors.append(client)
        verify_health(client.health(),c["workUntil"],c["expires"],time.time())
    gate=BoundaryHealth(monitors[0].health,c["workUntil"],c["expires"],operator=lambda:stop_marker(c))
    l=a["loadPolicy"];source=SourceLoadGate(l["minAvailableMiB"],l["maxLoadPerCPU"],l["maxIOWaitPct"])
    lanes=[{**manifest,"factory":lambda lane=lane:RootLane(c,lane,client_class=factory)} for manifest,lane in zip(m["lanes"],c["lanes"])]
    def cleanup(_):
        # Only an independently authenticated target proof, delivered via the
        # approved management plane, may inhabit this root-only path. Never
        # infer target cleanup from exiting source or from elapsed TTL.
        try:return json.loads(private_read(c["completionEvidence"],8192))
        except (ValueError,OSError):return None
    result=compose(parent,p,lanes,source,read_linux_sample,gate,cleanup)
    require(private_digest(c["index"]).hex()==a["indexSha256"] and private_digest(c["originalJournal"])==original_digest,"source immutable pin changed: incident")
    return result
