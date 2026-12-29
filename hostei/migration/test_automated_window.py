"""Synthetic-only automated boundaries, no network, credentials or real content."""
import json,os,pathlib,shutil,sqlite3,tempfile,time,unittest
from unittest.mock import patch
from window_health import WindowHealth,verify_health,MIB,REQUIRED
from automated_window import BoundaryHealth,DurableWindow,pair_plan,execute_automated,base_copy,persistent_parent,private_digest
from dual_window_scheduler import run,POLICY
from dual_window_scheduler_ci import Lane
class Health(unittest.TestCase):
    def setUp(self):
        self.now=100.;self.mem=40*MIB;self.events={k:0 for k in REQUIRED}
        self.h=WindowHealth(500,600,stats=lambda:(self.mem,256*MIB,dict(self.events)),clock=lambda:self.now)
        self.h.sample()
    def tick(self,n=1):self.now+=n;self.h.sample()
    def test_two_high_samples_sticky(self):
        self.mem=160*MIB;self.tick()
        self.assertFalse(self.h.status()["stop"])
        self.tick();self.assertTrue(self.h.status()["stop"])
        self.mem=10*MIB;self.tick();self.assertTrue(self.h.status()["stop"])
        with self.assertRaises(ValueError):self.h.admit()
    def test_max_event_immediate_admission(self):
        self.events["max"]=1
        with self.assertRaises(ValueError):self.h.admit()
        self.assertTrue(self.h.status()["stop"])
    def test_missing_events_and_stale(self):
        del self.events["oom"];self.tick();self.assertTrue(self.h.status()["stop"])
        self.h=WindowHealth(500,600,stats=lambda:(40*MIB,256*MIB,{k:0 for k in REQUIRED}),clock=lambda:self.now)
        self.h.sample();self.now+=5;self.assertTrue(self.h.status()["stop"])
    def test_wrong_identity_or_sequence_latches(self):
        o=self.h.status()
        self.assertEqual(verify_health(o,500,600,self.now),1)
        for change in ({"expires":700},{"samples":0},{"limit":128*MIB},{"stop":True},{"sampledAt":self.now-8},{"events":{}},{"events":{**o["events"],"oom":1}}):
            g=BoundaryHealth(lambda:{**o,**change},500,600,clock=lambda:self.now)
            self.assertTrue(g());self.assertTrue(g.stopped)
        g=BoundaryHealth(lambda:o,500,600,clock=lambda:self.now)
        self.assertFalse(g());self.now+=5;self.assertTrue(g());self.now-=5;self.assertTrue(g())
    def test_real_scheduler_health_stop_after_completed_wave(self):
        lanes=[Lane("a",96),Lane("b",96)]
        def fetch():
            if sum(l.cursor for l in lanes)>=64:self.events["max"]=1;self.tick()
            return self.h.status()
        b=BoundaryHealth(fetch,500,600,clock=lambda:self.now)
        checkpoints=[]
        result=run([lambda:lanes[0],lambda:lanes[1]],cleanup=lambda d:True,stop_requested=b,checkpoint=checkpoints.append)
        self.assertEqual((result["status"],result["verified"],result["waves"]),("STOP_REQUESTED",64,1))
        self.assertEqual(len(checkpoints),1)
        self.assertEqual(b.reason,"health_rejected")
        self.assertTrue(all(l.closed and len(l.plans)==1 for l in lanes))
    def test_unequal_tail_and_durable_no_same_window_retry(self):
        with tempfile.TemporaryDirectory() as d:
            cap={"max_messages":2048,"max_bytes":512*MIB}
            cp=DurableWindow(d,"synthetic-tail-123",cap)
            lanes=[Lane("a",513),Lane("b",241)]
            try:
                result=run([lambda:lanes[0],lambda:lanes[1]],policy={**POLICY,**cap},cleanup=lambda d:True,checkpoint=cp.checkpoint)
                self.assertEqual(result["counts"],[513,241]);self.assertEqual(cp.prev["verified"],754)
                cp.final(result,None)
            finally:cp.close()
            rows=[json.loads(x) for x in cp.path.read_text().splitlines()]
            self.assertEqual(rows[0]["event"],"opened");self.assertEqual(rows[-1]["event"],"finished")
            self.assertEqual(rows[-2]["counts"],[513,241])
            with self.assertRaises(FileExistsError):DurableWindow(d,"synthetic-tail-123",cap)
    def test_checkpoint_failure_stops_without_next_send(self):
        lanes=[Lane("a",96),Lane("b",96)]
        def fail(_):raise OSError("synthetic disk error")
        out=run([lambda:lanes[0],lambda:lanes[1]],cleanup=lambda d:False,checkpoint=fail)
        self.assertEqual(out["transferStatus"],"RECONCILE_PENDING")
        self.assertEqual(out["verified"],64)
        self.assertTrue(all(l.closed and len(l.plans)==1 for l in lanes))
    def test_sequence_plan_isolation(self):
        def r(id,n,**x):return {"id":id,"compatible":True,"foldersExact":True,"unresolved":False,"eligibleMessages":n,**x}
        result=pair_plan([r("a",100),r("b",17),r("c",1000),r("d",0),r("e",3,unresolved=True),r("f",4,compatible=False),r("g",6,foldersExact=False)])
        self.assertEqual(result["pairs"],[("c","a")]);self.assertEqual(result["excluded"],{"d":"no_messages","e":"validation_only","f":"verifier","g":"folders","b":"single_lane_review"})
    def prepare_ledgers(self,d):
        old=pathlib.Path(d)/"original.sqlite";staged=pathlib.Path(d)/"staged.sqlite"
        db=sqlite3.connect(old)
        db.execute("CREATE TABLE fixture (n)");db.execute("INSERT INTO fixture VALUES(1)");db.commit();db.close()
        old.chmod(0o600);shutil.copyfile(old,staged);staged.chmod(0o600)
        return {"originalJournal":str(old),"stagedJournal":str(staged)}
    def test_persistent_copy_and_wal_gate(self):
        with tempfile.TemporaryDirectory(dir=os.getcwd()) as d:
            c=self.prepare_ledgers(d)
            def connect(p):return sqlite3.connect(pathlib.Path(p).as_uri()+"?mode=ro",uri=True)
            with patch("automated_window.protected_db",side_effect=connect):
                parent,h=base_copy(c);self.assertEqual(str(parent),d)
                self.assertEqual(h,private_digest(c["originalJournal"]))
                p=pathlib.Path(c["stagedJournal"]+"-wal");p.write_bytes(b"nonempty")
                with self.assertRaises(Exception):base_copy(c)
                p.unlink()
                db=sqlite3.connect(c["stagedJournal"]);db.execute("INSERT INTO fixture VALUES(2)");db.commit();db.close()
                with self.assertRaises(Exception):base_copy(c)
                self.assertEqual(h,private_digest(c["originalJournal"]))
        with tempfile.TemporaryDirectory(dir="/tmp") as d:
            with self.assertRaises(Exception):persistent_parent(d+"/ledger")
    def test_root_entry_actual_scheduler_with_scoped_fixture(self):
        with tempfile.TemporaryDirectory(dir=os.getcwd()) as d:
            now=time.time();wid="synthetic-root-wiring"
            lanes=[{"accountId":"a","tokenFile":"a"},{"accountId":"b","tokenFile":"b"}]
            c={"windowId":wid,"workUntil":now+1199,"drainUntil":now+1799,"expires":now+2699,"lanes":lanes,"hostname":"fiction.example","port":2443,"peer":"192.0.2.1","ca":"fixture","rollbackArmedEvidence":d+"/armed","completionEvidence":d+"/completed"}
            c.update(self.prepare_ledgers(d))
            cap={"max_messages":2048,"max_bytes":512*MIB}
            policy={"windowId":wid,"leafSha256":"a"*64,"caps":cap}
            def read(p,*_):return json.dumps(policy if p=="approval" else {"id":p,"secret":"API_synthetic"}) if p!="completed" else (_ for _ in ()).throw(FileNotFoundError())
            def health():
                return {"version":1,"workUntil":c["workUntil"],"expires":c["expires"],"sampledAt":time.time(),"samples":1,"current":40*MIB,"peak":40*MIB,"limit":256*MIB,"events":{k:0 for k in REQUIRED},"highStreak":0,"stop":False}
            class Monitor:
                def __init__(self,*args,leaf_sha):self.aid=args[-2];assert leaf_sha=="a"*64
                def health(self):return health()
            fixtures=[Lane("a",513),Lane("b",241)]
            def lane(cfg,l,client_class):return fixtures[0] if l["accountId"]=="a" else fixtures[1]
            with patch("automated_window.protected_db",side_effect=lambda p:sqlite3.connect(pathlib.Path(p).as_uri()+"?mode=ro",uri=True)),patch("automated_window.load",return_value=c),patch("automated_window.private_read",side_effect=read),patch("automated_window.LeafPinnedV2",Monitor),patch("automated_window.RootLane",side_effect=lane),patch("automated_window.stop_marker",return_value=False):
                out=execute_automated("fiction","approval")
                self.assertEqual(out["counts"],[513,241]);self.assertEqual(out["status"],"CLEANUP_UNCONFIRMED")
                self.assertEqual(out["transferStatus"],"INDEX_END_OR_BUDGET")
                with self.assertRaises(FileExistsError):execute_automated("fiction","approval")
if __name__=="__main__":unittest.main()
