"""Synthetic-qualified candidate: bounded cgroup health; same isolated TLS scope.
No privileged host introspection or new credential. Independent host TTL required.
"""
import threading,time
from gateway_memory import cgroup_stats,MIB
REQUIRED={"low","high","max","oom","oom_kill"}
THRESHOLD=160*MIB
class WindowHealth:
    def __init__(self,work_until,expires,stats=cgroup_stats,clock=time.time):
        self.work_until=work_until;self.expires=expires;self.stats=stats;self.clock=clock
        self.lock=threading.Lock();self.finished=threading.Event()
        self.samples=0;self.peak=0;self.high=0;self.stop=False;self.last=None;self.prev=None
    def sample(self):
        with self.lock:
            try:
                cur,lim,events=self.stats();now=self.clock()
                if lim!=256*MIB or not 0<=cur<=lim or not REQUIRED<=set(events) or any(type(v)!=int or v<0 for v in events.values()):raise ValueError("bad cgroup")
                if self.prev is not None:
                    if now<self.prev or now-self.prev>4: self.stop=True
                if cur>=THRESHOLD:
                    if self.prev is None or now-self.prev>=0.8:self.high+=1
                else:self.high=0
                if any(events.get(k,0) for k in ("max","oom","oom_kill","oom_group_kill")) or self.high>=2:self.stop=True
                self.samples+=1;self.peak=max(self.peak,cur);self.prev=now
                self.last={"version":1,"workUntil":self.work_until,"expires":self.expires,"sampledAt":now,"samples":self.samples,"current":cur,"peak":self.peak,"limit":lim,"events":{k:events[k] for k in sorted(REQUIRED)},"highStreak":self.high,"stop":self.stop}
            except Exception:
                self.stop=True
                if self.last is not None:self.last={**self.last,"stop":True}
    def status(self):
        with self.lock:
            if self.last is None:raise ValueError("health unavailable")
            if not 0<=self.clock()-self.last["sampledAt"]<=4:self.stop=True
            return {**self.last,"stop":self.stop}
    def admit(self):
        state=self.status()
        if state["stop"] or self.clock()>=self.work_until:raise ValueError("health stopped")
        try:
            cur,lim,events=self.stats()
            if lim!=256*MIB or not 0<=cur<=lim or not REQUIRED<=set(events) or any(events.get(k,0) for k in ("max","oom","oom_kill","oom_group_kill")):
                raise ValueError("cgroup event")
        except Exception:
            with self.lock:self.stop=True
            raise ValueError("health stopped")
    def start(self):
        self.sample()
        if self.last is None or self.stop:raise ValueError("health startup failed")
        def loop():
            while not self.finished.wait(1):self.sample()
        self.thread=threading.Thread(target=loop,daemon=True);self.thread.start()
    def close(self):
        self.finished.set()
        if hasattr(self,"thread"):self.thread.join(timeout=2)

def verify_health(o,work_until,expires,now,previous=0):
    keys={"version","workUntil","expires","sampledAt","samples","current","peak","limit","events","highStreak","stop"}
    if type(o)!=dict or set(o)!=keys or o["version"]!=1 or o["workUntil"]!=work_until or o["expires"]!=expires:raise ValueError("health identity")
    if type(o["sampledAt"]) not in (float,int) or not -2<=now-o["sampledAt"]<=4 or now>=work_until:raise ValueError("stale health")
    if any(type(o[k])!=int for k in ("samples","current","peak","limit","highStreak")) or previous<0 or o["samples"]<max(1,previous):raise ValueError("health sequence")
    if o["limit"]!=256*MIB or not 0<=o["current"]<=o["peak"]<=o["limit"] or not 0<=o["highStreak"]<2 or o["stop"] is not False:raise ValueError("health stopped")
    if type(o["events"])!=dict or set(o["events"])!=REQUIRED or any(type(v)!=int or v<0 for v in o["events"].values()) or any(o["events"][k] for k in ("max","oom","oom_kill")):raise ValueError("health events")
    return o["samples"]
