"""Synthetic-only protected operator stop marker tests."""
import json,os,pathlib,tempfile,unittest
from window_root_adapter import stop_marker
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
