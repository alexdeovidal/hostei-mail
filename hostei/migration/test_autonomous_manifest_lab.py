import unittest
from autonomous_manifest_lab import ManifestBoundLane,SourceLoadGate,digest_row
from dual_window_scheduler import run,POLICY
class FakeSource:
    def __init__(self,rows):self.rows=rows
    def row(self,rid):return self.rows[rid]
class FakeLane:
    def __init__(self,base,mode="ok"):
        self.src=FakeSource({i:[f"fixture/cur/{i}", "fixture",str(i),"cur",7,123,i,1] for i in range(base,base+3)})
        self.order=[base,base+1];self.base=base;self.sent=[];self.mode=mode;self.closed=False
    def preflight(self):return str(self.base)
    def plan(self,n,b):
        chosen=self.order[len(self.sent):][:min(n,b//7)]
        if self.mode=="outside":chosen=[self.base+2]
        if self.mode=="skip":chosen=[self.base+1]
        return {"ids":chosen,"bytes":7*len(chosen),"next_cursor":chosen[-1] if chosen else self.base+1,"deferred":{},"end":not chosen}
    def advance_empty(self,p):return False
    def send(self,p):
        self.sent+=p["ids"]
        if self.mode=="after_commit":raise RuntimeError("synthetic ambiguous commit")
        return len(p["ids"]),p["bytes"]
    def check_counts(self):pass
    def reconcile_and_close(self,deadline):self.closed=True
def wrapped(base,mode="ok"):
    l=FakeLane(base,mode);rows=[{"id":i,"bytes":7,"rowSha256":digest_row(l.src.row(i))} for i in l.order];return l,ManifestBoundLane(l,rows)
class ManifestTest(unittest.TestCase):
    def execute(self,l,r,checkpoint=lambda _:None,stop=lambda:False):
        return run([lambda:l,lambda:r],policy={**POLICY,"max_messages":4,"max_bytes":28},clock=lambda:0,cleanup=lambda _:True,checkpoint=checkpoint,stop_requested=stop)
    def test_scheduler_exact_manifest(self):
        l,a=wrapped(1);r,b=wrapped(20);bound=[];o=self.execute(a,b,bound.append)
        self.assertEqual(o["verified"],4);self.assertEqual(o["status"],"WINDOW_LIMIT");self.assertEqual(bound[-1]["verified"],4);self.assertEqual(l.sent,[1,2]);self.assertEqual(r.sent,[20,21]);self.assertTrue(l.closed and r.closed)
    def test_outside_or_skip_blocked_before_any_append(self):
        for mode in ("outside","skip"):
            l,a=wrapped(1,mode);r,b=wrapped(20);o=self.execute(a,b)
            self.assertEqual(o["transferStatus"],"RECONCILE_PENDING");self.assertEqual(l.sent+r.sent,[])
    def test_index_drift_preflight(self):
        l,a=wrapped(1);r,b=wrapped(20);l.src.rows[1][5]+=1;o=self.execute(a,b)
        self.assertEqual(o["transferStatus"],"RECONCILE_PENDING");self.assertEqual(l.sent+r.sent,[])
    def test_ambiguous_commit_never_retry_same_job(self):
        l,a=wrapped(1,"after_commit");r,b=wrapped(20);o=self.execute(a,b)
        self.assertEqual(o["transferStatus"],"RECONCILE_PENDING");self.assertEqual(l.sent,[1,2])
        with self.assertRaises(Exception):a.send({"ids":[1,2],"bytes":14})
        self.assertEqual(l.sent,[1,2])
    def test_load_guard_sticky(self):
        g=SourceLoadGate(2048,1.0,5);v={"sampledAt":100,"availableMiB":4096,"loadPerCPU":0.25,"ioWaitPct":0,"swapIO":0,"postfixActive":True,"dovecotActive":True}
        self.assertTrue(g.allow(v,100));self.assertFalse(g.allow(dict(v,swapIO=1),101));self.assertFalse(g.allow(dict(v,sampledAt=102),102))
        for bad in (dict(v,availableMiB=1024),dict(v,loadPerCPU=1.1),dict(v,ioWaitPct=6),dict(v,dovecotActive=False),dict(v,sampledAt=0)):
            self.assertFalse(SourceLoadGate(2048,1.0,5).allow(bad,100))
if __name__=="__main__":unittest.main()
