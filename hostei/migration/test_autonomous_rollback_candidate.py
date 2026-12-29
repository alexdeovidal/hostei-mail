import hashlib,json,pathlib,tempfile,time,unittest
from autonomous_rollback_candidate import execute
class RollbackCandidateTest(unittest.TestCase):
    def fixture(self,d,fail=False,badproof=False,huge=False,future=False):
        p=pathlib.Path(d);state=p/"synthetic-revoked";evidence=p/"evidence";window="synthetic-window-012345";manifest="a"*64
        rollback=p/"rollback";verify=p/"verify";rollback.write_text("#!/bin/sh\n"+("exit 1\n" if fail else "touch '"+str(state)+"'\n"));rollback.chmod(0o700)
        expected={"window":window,"manifest_hash":manifest,"keys_revoked":not badproof,"gateway_absent":True,"port_closed":True,"rules_removed":True,"motor_unchanged":True,"pending":1,"verified":1}
        text="head -c 9000 /dev/zero\n" if huge else "printf '%s' '"+json.dumps(expected,separators=(",",":"))+"'\n"
        verify.write_text("#!/bin/sh\ntest -f '"+str(state)+"' || exit 1\n"+text);verify.chmod(0o700)
        now=int(time.time());plan={"windowId":window,"rollbackPath":str(rollback),"rollbackSha256":hashlib.sha256(rollback.read_bytes()).hexdigest(),"verifyPath":str(verify),"verifySha256":hashlib.sha256(verify.read_bytes()).hexdigest(),"evidencePath":str(evidence),"manifestHash":manifest,"maxMessages":2,"workUntil":now-20,"drainUntil":now+200 if future else now-1,"expires":now+1000}
        q=p/"plan";q.write_text(json.dumps(plan));q.chmod(0o600)
        return state,evidence,q,window,rollback,expected
    def test_idempotent_exact_independent_readback(self):
        with tempfile.TemporaryDirectory() as d:
            state,evidence,q,window,rollback,expected=self.fixture(d)
            self.assertTrue(execute(str(q),window));self.assertTrue(state.exists());self.assertEqual(json.loads(evidence.read_text()),expected);self.assertEqual(evidence.stat().st_mode&0o777,0o600)
            self.assertTrue(execute(str(q),window));self.assertEqual(json.loads(evidence.read_text()),expected)
    def test_no_false_proof(self):
        for kw in ({"fail":True},{"badproof":True},{"huge":True}):
            with tempfile.TemporaryDirectory() as d:
                state,evidence,q,window,rollback,expected=self.fixture(d,**kw)
                self.assertFalse(execute(str(q),window));self.assertFalse(evidence.exists())
    def test_plan_tamper_wrong_scope_and_early_revoke_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            state,evidence,q,window,rollback,expected=self.fixture(d)
            with self.assertRaises(Exception):execute(str(q),"wrong-window-012345")
            rollback.write_text(rollback.read_text()+"\n# tampered")
            with self.assertRaises(Exception):execute(str(q),window)
            self.assertFalse(state.exists());self.assertFalse(evidence.exists())
        with tempfile.TemporaryDirectory() as d:
            state,evidence,q,window,rollback,expected=self.fixture(d,future=True)
            with self.assertRaises(Exception):execute(str(q),window)
            self.assertFalse(state.exists())
if __name__=="__main__":unittest.main()
