"""Synthetic-only protected operator stop marker tests."""
import json,os,pathlib,tempfile,unittest,time
from unittest.mock import patch
from window_root_adapter import stop_marker,execute
from request_window_stop import request_stop
class StopMarker(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.parent=pathlib.Path(self.tmp.name);self.parent.chmod(0o700)
        self.c={"rollbackArmedEvidence":str(self.parent/"rollback.json"),"windowId":"fixture-window-unique"}
        self.path=self.parent/"window-stop.json"
    def tearDown(self):self.tmp.cleanup()
    def write(self,obj):
        self.path.write_text(json.dumps(obj));self.path.chmod(0o600)
    def test_absent_continue_present_stop(self):
        self.assertFalse(stop_marker(self.c))
        self.write({"windowId":self.c["windowId"],"stopRequested":True})
        self.assertTrue(stop_marker(self.c))
    def test_atomic_writer_idempotent_and_no_overwrite(self):
        cfg=self.parent/"config.json";cfg.write_text(json.dumps(self.c));cfg.chmod(0o600)
        self.assertTrue(request_stop(str(cfg)))
        before=self.path.read_bytes()
        self.assertFalse(request_stop(str(cfg)))
        self.assertEqual(before,self.path.read_bytes())
        self.assertEqual(self.path.stat().st_mode&0o777,0o600)
        self.path.unlink()
        self.write({"windowId":"different-window","stopRequested":True})
        with self.assertRaises(Exception):request_stop(str(cfg))
        self.assertEqual(json.loads(self.path.read_text())["windowId"],"different-window")
    def test_actual_adapter_wires_stop_reader_to_scheduler(self):
        cfg=self.parent/"config.json";cfg.write_text(json.dumps(self.c));cfg.chmod(0o600)
        now=time.time();c={**self.c,"workUntil":now+1200,"drainUntil":now+2100,"expires":now+3900,"completionEvidence":str(self.parent/"completion.json"),"lanes":[{},{}]}
        def fake_run(factories,policy,cleanup,stop_requested):
            self.assertEqual(len(factories),2)
            self.assertEqual((policy["max_messages"],policy["max_bytes"]),(2048,512*1024*1024))
            self.assertFalse(stop_requested())
            self.assertTrue(request_stop(str(cfg)))
            self.assertTrue(stop_requested())
            return {"wired":True}
        with patch("window_root_adapter.run",side_effect=fake_run):
            self.assertEqual(execute(c,{"max_messages":2048,"max_bytes":512*1024*1024}),{"wired":True})
            with self.assertRaises(Exception):execute(c,{"max_messages":10001,"max_bytes":1})
    def test_wrong_or_malformed_scope_fails_closed(self):
        for obj in ({"windowId":"other","stopRequested":True},{"windowId":self.c["windowId"],"stopRequested":False},{"windowId":self.c["windowId"],"stopRequested":True,"extra":1}):
            self.write(obj)
            with self.assertRaises(Exception):stop_marker(self.c)
    def test_symlink_and_permissions_rejected(self):
        target=self.parent/"other";target.write_text(json.dumps({"windowId":self.c["windowId"],"stopRequested":True}));target.chmod(0o600);self.path.symlink_to(target)
        with self.assertRaises(Exception):stop_marker(self.c)
        self.path.unlink();self.write({"windowId":self.c["windowId"],"stopRequested":True});self.path.chmod(0o644)
        with self.assertRaises(Exception):stop_marker(self.c)
        self.path.chmod(0o600);self.parent.chmod(0o755)
        with self.assertRaises(Exception):stop_marker(self.c)
        self.parent.chmod(0o700)
if __name__=="__main__":unittest.main()
