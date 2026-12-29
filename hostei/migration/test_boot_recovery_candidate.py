import hashlib,json,pathlib,tempfile,unittest
from boot_recovery_candidate import execute_candidate
from test_autonomous_rollback_candidate import RollbackCandidateTest
OLD="11111111-2222-3333-4444-555555555555"
NEW="66666666-7777-8888-9999-aaaaaaaaaaaa"
def wrap(q,old=OLD):
    p=pathlib.Path(q).parent/"boot-plan";p.write_text(json.dumps({"originalBootId":old,"rollbackPlan":json.loads(q.read_text())}));p.chmod(0o600)
    return str(p),hashlib.sha256(p.read_bytes()).hexdigest()
class BootMismatch(unittest.TestCase):
    def test_same_boot_does_not_revoke(self):
        with tempfile.TemporaryDirectory() as d:
            state,evidence,q,*_=RollbackCandidateTest().fixture(d,future=True)
            p,h=wrap(q);self.assertEqual(execute_candidate(p,h,lambda:OLD),"SAME_BOOT_NOOP");self.assertFalse(state.exists());self.assertFalse(evidence.exists())
    def test_early_after_boot_change_and_idempotent(self):
        with tempfile.TemporaryDirectory() as d:
            state,evidence,q,window,rollback,expected=RollbackCandidateTest().fixture(d,future=True)
            p,h=wrap(q)
            for _ in range(2):
                self.assertEqual(execute_candidate(p,h,lambda:NEW),"BOOT_REVOKED_VERIFIED");self.assertTrue(state.exists());self.assertEqual(json.loads(evidence.read_text()),expected)
    def test_failclosed_callback_or_verifier(self):
        for kw in ({"fail":True},{"badproof":True},{"huge":True}):
            with tempfile.TemporaryDirectory() as d:
                state,evidence,q,*_=RollbackCandidateTest().fixture(d,future=True,**kw)
                p,h=wrap(q);self.assertEqual(execute_candidate(p,h,lambda:NEW),"BOOT_REVOKE_UNCONFIRMED");self.assertFalse(evidence.exists())
    def test_plan_or_boot_invalid(self):
        with tempfile.TemporaryDirectory() as d:
            state,evidence,q,window,rollback,expected=RollbackCandidateTest().fixture(d,future=True)
            p,h=wrap(q)
            with self.assertRaises(Exception):execute_candidate(p,"0"*64,lambda:NEW)
            with self.assertRaises(Exception):execute_candidate(p,h,lambda:"unknown")
            rollback.write_text(rollback.read_text()+"\n# changed")
            with self.assertRaises(Exception):execute_candidate(p,h,lambda:NEW)
            self.assertFalse(state.exists());self.assertFalse(evidence.exists())
if __name__=="__main__":unittest.main()
