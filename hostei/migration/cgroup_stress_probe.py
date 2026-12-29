"""GitHub-hosted CI only: read the synthetic gateway's cgroup v2, not a real server."""
import os,pathlib,subprocess,threading,time
MIB=1024*1024
class Probe:
    def __init__(self,container):
        assert os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("RUNNER_ENVIRONMENT")=="github-hosted"
        assert container=="hostei-fixture-gateway"
        pid=int(subprocess.check_output(["docker","inspect","-f","{{.State.Pid}}",container],text=True).strip())
        rel=next(line.split(":",2)[2] for line in pathlib.Path(f"/proc/{pid}/cgroup").read_text().splitlines() if line.startswith("0::"))
        self.path=pathlib.Path("/sys/fs/cgroup")/rel.lstrip("/")
        assert int((self.path/"memory.max").read_text())==256*MIB
        self.start_events=self.events();self.last_events=self.start_events;self.peak=0;self.anon_peak=0
        self.samples=0;self.error=None;self.stop=threading.Event();self.finished=False
        self.thread=threading.Thread(target=self.loop,daemon=True);self.thread.start()
    def events(self):return {k:int(v) for k,v in (line.split() for line in (self.path/"memory.events").read_text().splitlines())}
    def loop(self):
        while not self.stop.is_set():
            try:
                current=int((self.path/"memory.current").read_text())
                stat={k:int(v) for k,v in (line.split() for line in (self.path/"memory.stat").read_text().splitlines())}
                self.last_events=self.events()
                self.peak=max(self.peak,current);self.anon_peak=max(self.anon_peak,stat["anon"]);self.samples+=1
                if self.samples%20==0:
                    print("MEMORY_SAMPLE",self.samples,current,self.peak,self.anon_peak,self.last_events.get("max"),self.last_events.get("oom_kill"),flush=True)
            except (OSError,ValueError,KeyError) as e:
                self.error=type(e).__name__;break
            self.stop.wait(.5)
    def finish(self,strict=True):
        if self.finished:return
        self.finished=True;self.stop.set();self.thread.join(timeout=5)
        try:
            self.last_events=self.events()
            if (self.path/"memory.peak").exists():self.peak=max(self.peak,int((self.path/"memory.peak").read_text()))
        except OSError as e:self.error=type(e).__name__
        delta={k:self.last_events.get(k,0)-self.start_events.get(k,0) for k in ("max","oom","oom_kill","oom_group_kill")}
        print("MEMORY_FINAL",self.samples,self.peak,self.anon_peak,delta,"ERROR",self.error,flush=True)
        if strict:
            assert self.samples>20 and not self.error and all(v==0 for v in delta.values()),"memory pressure/oom/telemetry failure"
            assert self.peak<=220*MIB,"insufficient 36MiB cgroup headroom"
