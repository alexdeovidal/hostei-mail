import hashlib,multiprocessing,os,pathlib,tempfile,unittest
from autonomous_lifecycle_lab import Policy,Supervisor,canonical,manifest_binding,persist_once,completion,recover_action,Stop

def crash_after_intent(path,window):
    persist_once(path,window,{"state":"append_started"})
    os._exit(29)

class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.rows=[{"account":"a"*64,"ref":"1"*64,"bytes":123},{"account":"b"*64,"ref":"2"*64,"bytes":456}]
        self.p=Policy("lab-window-012345",hashlib.sha256(canonical(self.rows)).hexdigest(),("a"*64,"b"*64),2,579,3700,4600,5800)
        self.now=1000
    def view(self,now=None,**kw):
        return {"window":self.p.window,"verified":10,"pending":0,"inflight":0,"heartbeat":self.now if now is None else now,"storage_ok":True,"source_ok":True,"engine_ok":True,"worker_done":False,"worker_error":False}|kw
    def supervisor(self):return Supervisor(self.p,10,2,self.now)
    def test_manifest(self):
        self.p.check(1000);self.assertEqual(manifest_binding(self.p,self.rows),(2,579))
        for rows in (self.rows[::-1],self.rows+[self.rows[0]],self.rows[:1],[dict(self.rows[0],bytes=124),self.rows[1]],[dict(self.rows[0],account="c"*64),self.rows[1]]):
            with self.assertRaises(Stop):manifest_binding(self.p,rows)
    def test_crash_marker_no_relaunch_or_resend(self):
        with tempfile.TemporaryDirectory() as d:
            p=multiprocessing.Process(target=crash_after_intent,args=(d,self.p.window));p.start();p.join(10)
            self.assertEqual(p.exitcode,29);f=pathlib.Path(d)/(self.p.window+".intent");before=f.read_bytes()
            with self.assertRaises(FileExistsError):persist_once(d,self.p.window,{"state":"retry"})
            self.assertEqual(before,f.read_bytes());self.assertEqual(f.stat().st_mode&0o777,0o600)
            for s in ("reserved","append_started","unknown"):self.assertEqual(recover_action(s),"READ_ONLY_RECONCILE")
            self.assertEqual(recover_action("verified"),"SKIP_VERIFIED")
    def test_normal_cap_then_drain(self):
        q=self.supervisor();self.assertEqual(q.evaluate(1000,self.view()),"RUN")
        self.assertEqual(q.evaluate(1001,self.view(1001,verified=12,inflight=1)),"STOP_NEW_ADMISSION_DRAIN")
        self.assertEqual(q.evaluate(1016,self.view(1016,verified=12,inflight=1)),"STOP_NEW_ADMISSION_DRAIN")
        self.assertEqual(q.evaluate(1017,self.view(1017,verified=12,inflight=0)),"REVOKE_AFTER_DRAIN")
    def test_failure_sticky_no_kill(self):
        q=self.supervisor();self.assertEqual(q.evaluate(1000,self.view(storage_ok=False,inflight=2)),"STOP_NEW_ADMISSION_DRAIN")
        self.assertEqual(q.evaluate(1001,self.view(1001,inflight=2)),"STOP_NEW_ADMISSION_DRAIN")
        self.assertEqual(q.evaluate(1016,self.view(1016,inflight=0)),"REVOKE_AFTER_DRAIN")
    def test_worker_crash_or_stale(self):
        q=self.supervisor();self.assertEqual(q.evaluate(1000,self.view(worker_error=True,pending=1,inflight=1)),"STOP_NEW_ADMISSION_DRAIN")
        self.assertEqual(q.evaluate(1035,None),"STOP_NEW_ADMISSION_DRAIN")
        self.assertEqual(q.evaluate(4600,None),"REVOKE_PRESERVE_PENDING")
        self.assertEqual(q.evaluate(5800,None),"EMERGENCY_REVOKE_PRESERVE_PENDING")
        q=self.supervisor();self.assertEqual(q.evaluate(1031,self.view()),"STOP_NEW_ADMISSION_DRAIN")
    def test_overcap_and_bad_identity(self):
        for view in (self.view(verified=13),self.view(window="wrong"),self.view(verified=9),self.view(pending=3),self.view(source_ok=False),self.view(engine_ok=False),self.view(heartbeat=1001)):
            q=self.supervisor();self.assertEqual(q.evaluate(1000,view),"STOP_NEW_ADMISSION_DRAIN")
    def test_deadline_and_no_handoff_proof(self):
        q=self.supervisor();self.assertEqual(q.evaluate(3700,self.view(3700)),"STOP_NEW_ADMISSION_DRAIN")
        self.assertEqual(q.evaluate(4600,None),"REVOKE_PRESERVE_PENDING")
        self.assertEqual(q.evaluate(5800,None),"EMERGENCY_REVOKE_PRESERVE_PENDING")
        e={"window":self.p.window,"manifest_hash":self.p.manifest_sha256,"keys_revoked":True,"gateway_absent":True,"port_closed":True,"rules_removed":True,"motor_unchanged":True,"verified":2,"pending":0}
        self.assertEqual(completion(self.p,e),"CLOSED_CHECKPOINT")
        self.assertEqual(completion(self.p,dict(e,verified=1,pending=1)),"VALIDATION_ONLY")
        for x in ("keys_revoked","gateway_absent","port_closed","rules_removed","motor_unchanged"):
            with self.assertRaises(Stop):completion(self.p,dict(e,**{x:False}))
        with self.assertRaises(Stop):completion(self.p,dict(e,verified=3))
    def test_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            os.chmod(d,0o755)
            with self.assertRaises(Stop):persist_once(d,self.p.window,{"state":"x"})
if __name__=="__main__":unittest.main()
