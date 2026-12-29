import hashlib,json,os,pathlib,tempfile,time,unittest
from autonomous_monitor_candidate import config
class MonitorCandidate(unittest.TestCase):
    def test_exact_scope_and_root_mode(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d);s=p/"status";s.mkdir(mode=0o755);reader=p/"reader";reader.write_text("{}");reader.chmod(0o600)
            a={"windowId":"synthetic-window-012345","deadlineNs":time.time_ns()+60*10**9,"endpoint":"https://s3.eu-central-003.backblazeb2.com","region":"eu-central-003","bucket":"synthetic-bucket","prefix":"production/","readerFile":str(reader),"statusDirectory":str(s),"intervalSeconds":1}
            def write(obj):
                q=p/"config";q.write_text(json.dumps(obj));q.chmod(0o600);return str(q),hashlib.sha256(q.read_bytes()).hexdigest()
            f,h=write(a);self.assertEqual(config(f,h,owner_uid=os.geteuid()),a)
            for bad in (dict(a,prefix=""),dict(a,endpoint="https://foreign.invalid"),dict(a,deadlineNs=0),dict(a,intervalSeconds=10),dict(a,statusDirectory="/tmp")):
                f,h=write(bad)
                with self.assertRaises(Exception):config(f,h,owner_uid=os.geteuid())
            f,h=write(a);s.chmod(0o777)
            with self.assertRaises(Exception):config(f,h,owner_uid=os.geteuid())
            s.chmod(0o755)
            with self.assertRaises(Exception):config(f,"0"*64,owner_uid=os.geteuid())
if __name__=="__main__":unittest.main()
