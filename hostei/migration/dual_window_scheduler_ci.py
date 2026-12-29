"""Synthetic scheduler contract tests; no network or credentials."""
import sqlite3,threading
from dual_window_scheduler import run,POLICY,bounded_plan,MIB
from indexed_jmap_runner import schema

class Lane:
    def __init__(self,id,n,size=1024,fail=False,clock=None):
        self.id=id;self.n=n;self.size=size;self.cursor=0;self.plans=[];self.fail=fail;self.closed=False;self.clock=clock
    def preflight(self):return self.id
    def plan(self,count,bytes_):
        n=min(count,bytes_//self.size,self.n-self.cursor)
        self.plans.append((count,bytes_,n))
        return {"ids":list(range(self.cursor+1,self.cursor+n+1)),"bytes":n*self.size,"next_cursor":self.cursor+n,"deferred":{},"end":self.cursor==self.n}
    def advance_empty(self,p):return False
    def send(self,p):
        if self.fail:raise RuntimeError("fixture ambiguous")
        self.cursor=p["next_cursor"]
        if self.clock:self.clock.advance(2700)
        return len(p["ids"]),p["bytes"]
    def check_counts(self):pass
    def reconcile_and_close(self,d):self.closed=True
class Clock:
    def __init__(self):self.t=0;self.lock=threading.Lock()
    def __call__(self):return self.t
    def advance(self,n):
        with self.lock:self.t+=n

def main():
    clean=[]
    def cleanup(d):clean.append(d);return True
    lanes=[Lane("a",6000),Lane("b",6000)]
    out=run([lambda:lanes[0],lambda:lanes[1]],cleanup=cleanup)
    assert out["verified"]==10000 and out["bytes"]==10000*1024 and all(l.closed for l in lanes) and len(clean)==1
    for l in lanes:
        assert l.plans[0][:2]==(32,16*MIB)
        assert all(c<=128 and b<=30*MIB for c,b,_ in l.plans)
    lanes=[Lane("a",6000,MIB),Lane("b",6000,MIB)]
    out=run([lambda:lanes[0],lambda:lanes[1]],cleanup=cleanup)
    assert out["bytes"]==4*1024*MIB and out["verified"]==4096
    lanes=[Lane("a",100,fail=True),Lane("b",100)]
    out=run([lambda:lanes[0],lambda:lanes[1]],cleanup=cleanup)
    assert out["status"]=="RECONCILE_PENDING" and out["verified"]==32 and all(len(l.plans)==1 and l.closed for l in lanes)
    lanes=[Lane("a",100),Lane("b",100)]
    out=run([lambda:lanes[0],lambda:lanes[1]],cleanup=lambda d:False)
    assert out["status"]=="CLEANUP_UNCONFIRMED"
    clock=Clock();lanes=[Lane("a",100,clock=clock),Lane("b",100)]
    out=run([lambda:lanes[0],lambda:lanes[1]],clock=clock,cleanup=cleanup)
    assert out["verified"]==64 and out["waves"]==1 and len(lanes[0].plans)==1
    lanes=[Lane("a",100),Lane("b",100,20*MIB)]
    out=run([lambda:lanes[0],lambda:lanes[1]],cleanup=cleanup)
    assert out["verified"]==0 and out["status"]=="PILOT_NO_TWO_CANDIDATES" and all(l.cursor==0 for l in lanes)
    lanes=[Lane("a",100),Lane("a",100)]
    out=run([lambda:lanes[0],lambda:lanes[1]],cleanup=cleanup)
    assert out["verified"]==0 and out["status"]=="RECONCILE_PENDING" and all(l.closed for l in lanes)
    # Graceful stop at the wave boundary: both in-flight lanes must finish,
    # counts reconciled, no next reservation or append.
    lanes=[Lane("a",100),Lane("b",100)]
    out=run([lambda:lanes[0],lambda:lanes[1]],cleanup=cleanup,stop_requested=lambda:sum(l.cursor for l in lanes)>=64)
    assert out["status"]=="STOP_REQUESTED" and out["verified"]==64 and out["waves"]==1 and all(l.closed and len(l.plans)==1 for l in lanes)
    lanes=[Lane("a",100),Lane("b",100)]
    out=run([lambda:lanes[0],lambda:lanes[1]],cleanup=cleanup,stop_requested=lambda:True)
    assert out["status"]=="STOP_REQUESTED" and out["verified"]==0 and all(l.closed and not l.plans for l in lanes)
    # Source planner: oversize/solo/deleted/empty counted by class; small pilot
    # cannot skip an ordinary 20MiB record just because pilot bytes exhausted.
    class Source:
        def __init__(self):
            self.db=sqlite3.connect(":memory:")
            self.db.execute("CREATE TABLE source_index(relative_path TEXT)")
            self.rows=[]
            for i,(size,flag) in enumerate(((51*MIB,""),(35*MIB,""),(0,""),(2,"T"),(20*MIB,"S"),(50,""))):
                k=str(i);path="a/cur/"+k+":2,"+flag
                self.db.execute("INSERT INTO source_index VALUES(?)",(path,))
                self.rows.append((path,"a",k,"cur",size,0,0,0))
        def row(self,rid):return self.rows[rid-1]
    source=Source();j=sqlite3.connect(":memory:");schema(j)
    a=bounded_plan(source,j,"a",{"a":"x"},{},0,32,16*MIB)
    assert a["ids"]==[] and a["next_cursor"]==4 and a["deferred"]=={"oversize":1,"solo":1,"empty":1,"deleted_or_passed":1,"verified":0,"budget_wait":1}
    b=bounded_plan(source,j,"a",{"a":"x"},{},a["next_cursor"],64,30*MIB)
    assert b["ids"]==[5,6] and b["bytes"]==20*MIB+50
    print("PASS strict two lanes, exact 10k/4GiB, pilot/ramp, no oversize or solo skip, deadline, failed sibling stop, duplicate account rejection, cleanup unconfirmed")
if __name__=="__main__":main()
