"""Synthetic contract tests for memory admission and weighted readback."""
import os,threading,time,unittest
from unittest.mock import patch
import gateway_memory as m

class GuardTests(unittest.TestCase):
    def setUp(self):self.old=os.environ.get("HOSTEI_MEMORY_GUARD");os.environ["HOSTEI_MEMORY_GUARD"]="true"
    def tearDown(self):
        if self.old is None:os.environ.pop("HOSTEI_MEMORY_GUARD",None)
        else:os.environ["HOSTEI_MEMORY_GUARD"]=self.old
        self.assertEqual(m._inflight,0)
    def test_admit_and_deny_before_body(self):
        with patch.object(m,"cgroup_stats",return_value=(100*m.MIB,256*m.MIB,{"oom":0,"oom_kill":0})):
            m.admit_envelope(30*m.MIB)
        with patch.object(m,"cgroup_stats",return_value=(190*m.MIB,256*m.MIB,{"oom":0,"oom_kill":0})):
            with self.assertRaises(ValueError):m.admit_envelope(30*m.MIB)
        with patch.object(m,"cgroup_stats",return_value=(100*m.MIB,256*m.MIB,{"oom":1,"oom_kill":0})):
            with self.assertRaises(ValueError):m.admit_envelope(1)
    def test_weighted_readback_waits_without_overcommitting(self):
        entered=threading.Event();release=threading.Event();second_started=threading.Event();second_entered=threading.Event();errors=[]
        def first():
            try:
                with m.readback_reservation(24*m.MIB):
                    entered.set();assert release.wait(5)
            except BaseException as e:errors.append(e)
        def second():
            try:
                assert entered.wait(5);second_started.set()
                with m.readback_reservation(16*m.MIB):second_entered.set()
            except BaseException as e:errors.append(e)
        a=threading.Thread(target=first);b=threading.Thread(target=second);a.start();b.start()
        self.assertTrue(second_started.wait(5));self.assertFalse(second_entered.wait(.05))
        self.assertEqual(m._inflight,24*m.MIB);release.set();a.join(5);b.join(5)
        self.assertTrue(second_entered.is_set());self.assertFalse(errors)
    def test_oversize_and_release_on_failure(self):
        with self.assertRaises(ValueError):
            with m.readback_reservation(33*m.MIB):pass
        with self.assertRaises(RuntimeError):
            with m.readback_reservation(8*m.MIB):raise RuntimeError("fixture")
        self.assertEqual(m._inflight,0)
if __name__=="__main__":unittest.main()
