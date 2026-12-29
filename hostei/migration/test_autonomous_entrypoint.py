import unittest,tempfile,pathlib,hashlib,os
from unittest.mock import patch
from autonomous_entrypoint import main,pin
class Entry(unittest.TestCase):
    def test_explicit_mode_and_env(self):
        with patch("autonomous_entrypoint.os.geteuid",return_value=0),patch.dict(os.environ,{},clear=True):
            with self.assertRaises(Exception):main([])
            with self.assertRaises(Exception):main(["source"])
        with patch("autonomous_entrypoint.os.geteuid",return_value=0),patch.dict(os.environ,{"HOSTEI_AUTONOMOUS_APPROVED":"true"}):
            for argv in ([],["shell"],["source"],["monitor"],["rollback"],["local-revoke"]):
                with self.assertRaises(Exception):main(argv)
    def test_private_pin(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/"a";p.write_text("fixture");p.chmod(0o600)
            sha=hashlib.sha256(p.read_bytes()).hexdigest();pin(str(p),sha)
            with self.assertRaises(Exception):pin(str(p),"a"*64)
            p.chmod(0o644)
            with self.assertRaises(Exception):pin(str(p),sha)
if __name__=="__main__":unittest.main()
