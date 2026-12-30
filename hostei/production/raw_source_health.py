"""Source pilot guards: fail closed on active writer overlap or unhealthy RAID.
Pure validator separated from local bounded systemd/proc reads. No service actions.
"""
import os
import re
import subprocess
import time
from raw_b2_transport import require,Deadline


def classify(sample):
    require(set(sample)=={"load1","iowait","mem_mib","raid_ok","writer_states","swap_io","deadline"},"health_schema")
    require(type(sample["raid_ok"]) is bool and sample["raid_ok"],"raid_health")
    require(0<=sample["iowait"]<=5 and 0<=sample["load1"]<=4 and sample["mem_mib"]>=8192 and sample["swap_io"]==0,"source_pressure")
    require(type(sample["writer_states"]) is list and len(sample["writer_states"])==2 and all(a in ("active","inactive","failed") for a in sample["writer_states"]),"writer_state")
    require(sample["writer_states"].count("active")<=1,"writer_overlap")
    require(time.time()<sample["deadline"],"health_deadline")
    return True


def read_cap(path,limit=65536):
    with open(path,"r",encoding="ascii") as f:
        a=f.read(limit+1)
    require(len(a)<=limit,"proc_cap")
    return a


def procstat():
    cpu=read_cap("/proc/stat").splitlines()[0].split()
    require(cpu[0]=="cpu" and len(cpu)>=9,"cpu_stat")
    v=[int(x) for x in cpu[1:9]]
    return sum(v),v[4]


def swap():
    v={}
    for ln in read_cap("/proc/vmstat").splitlines():
        k,n=ln.split()
        if k in ("pswpin","pswpout"):v[k]=int(n)
    require(set(v)=={"pswpin","pswpout"},"swap_stat")
    return sum(v.values())


def raid():
    raw=read_cap("/proc/mdstat")
    m=re.search(r"(?m)^md1\s*:\s*active raid1[^\n]*\n([^\n]+)",raw)
    return bool(m and "[2/2] [UU]" in m.group(1) and not re.search(r"(?m)^\s*\[.*(?:recovery|resync|reshape|check)\s*=",raw))


class Guard:
    def __init__(self,units,deadline):
        require(isinstance(units,list) and len(set(units))==2 and all(re.fullmatch(r"(?:hostei-)?(?:gazeta|grupoexata|exata)-[a-z0-9.-]+\.service",x) for x in units),"writer_unit_scope")
        self.units=units;self.deadline=deadline;self.last=0
    def _states(self):
        states=[]
        for u in self.units:
            q=subprocess.run(["systemctl","show","--property=LoadState,ActiveState","--",u],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=5)
            require(q.returncode==0,"writer_status")
            kv=dict(x.split("=",1) for x in q.stdout.decode("ascii").splitlines())
            require(kv.get("LoadState")=="loaded" and kv.get("ActiveState") in ("active","inactive","failed"),"writer_status_unknown")
            states.append(kv["ActiveState"])
        return states
    def __call__(self):
        require(time.time()<self.deadline,"health_deadline")
        if time.monotonic()-self.last<2:return True
        t1,w1=procstat();s1=swap();time.sleep(1)
        t2,w2=procstat();s2=swap()
        require(t2>t1 and w2>=w1 and s2>=s1,"sample_drift")
        mem={}
        for line in read_cap("/proc/meminfo").splitlines():
            if line.startswith("MemAvailable:"):mem["available"]=int(line.split()[1])//1024
        require("available" in mem,"memory_info")
        ok=classify({"load1":os.getloadavg()[0],"iowait":100*(w2-w1)/(t2-t1),"mem_mib":mem["available"],"raid_ok":raid(),"writer_states":self._states(),"swap_io":s2-s1,"deadline":self.deadline})
        self.last=time.monotonic()
        return ok


class HealthDeadline(Deadline):
    def __init__(self,seconds,utc_expiry,guard,rate=1024*1024):
        self.guard=guard
        super().__init__(seconds,utc_expiry,rate=rate,calls=2)
    def check(self):
        require(self.guard() is True,"source_health")
        return super().check()
