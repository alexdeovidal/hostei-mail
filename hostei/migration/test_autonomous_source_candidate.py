import hashlib,json,pathlib,tempfile,unittest,os,time
from autonomous_source_candidate import read_linux_sample,load_approval
class SourceCandidateTest(unittest.TestCase):
    def test_linux_sample(self):
        stats=iter(["cpu 10 0 10 100 2 0 0 0\ncpu0 1\ncpu1 2","cpu 20 0 20 180 2 0 0 0\ncpu0 1\ncpu1 2","cpu 20 0 20 180 2 0 0 0\ncpu0 1\ncpu1 2"])
        def read(path):
            if path=="/proc/stat":return next(stats)
            if path=="/proc/vmstat":return "pswpin 1\npswpout 2\n"
            if path=="/proc/meminfo":return "MemAvailable: 8388608 kB\n"
            if path=="/proc/loadavg":return "0.50 0.75 1.0 1/100 99"
            raise AssertionError("unscoped read")
        out=read_linux_sample(read,lambda _:None,lambda:100,lambda name:name in ("postfix","dovecot"))
        self.assertEqual(out,{"sampledAt":100,"availableMiB":8192,"loadPerCPU":0.25,"ioWaitPct":0.0,"swapIO":0,"postfixActive":True,"dovecotActive":True})
    def test_bind_cfg_manifest_and_target_order(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d);now=int(time.time());c={"windowId":"fixture-window-012345","lanes":[{"accountId":"synthetic-A"},{"accountId":"synthetic-B"}],"workUntil":now+2600,"drainUntil":now+3400,"expires":now+5000}
            def write(name,obj):
                q=p/name;q.write_bytes(json.dumps(obj,separators=(",",":"),sort_keys=True).encode());q.chmod(0o600);return str(q),hashlib.sha256(q.read_bytes()).hexdigest()
            cf,ch=write("c",c);m={"windowId":c["windowId"],"lanes":[{"accountDigest":hashlib.sha256(x["accountId"].encode()).hexdigest(),"rows":[{"id":i+1,"bytes":10,"rowSha256":"a"*64}]} for i,x in enumerate(c["lanes"])]};mf,mh=write("m",m)
            a={"windowId":c["windowId"],"leafSha256":"b"*64,"maxMessages":2,"maxBytes":20,"manifestFileSha256":mh,"configSha256":ch,"indexSha256":"c"*64,"originalJournalSha256":"d"*64,"loadPolicy":{"minAvailableMiB":2048,"maxLoadPerCPU":1,"maxIOWaitPct":5}}
            af,_=write("a",a);ao,mo,po=load_approval(c,cf,af,mf);self.assertEqual(po.max_count,2);self.assertEqual(po.account_digests,tuple(x["accountDigest"] for x in m["lanes"]))
            write("m",{**m,"lanes":m["lanes"][::-1]})
            with self.assertRaises(Exception):load_approval(c,cf,af,mf)
            _,mh2=write("m",{**m,"lanes":m["lanes"][::-1]});write("a",{**a,"manifestFileSha256":mh2})
            with self.assertRaises(Exception):load_approval(c,cf,af,mf)
if __name__=="__main__":unittest.main()
