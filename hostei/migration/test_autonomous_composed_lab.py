import hashlib,tempfile,unittest,pathlib,json
from autonomous_composed_lab import compose
from autonomous_lifecycle_lab import Policy,canonical
from autonomous_manifest_lab import digest_row,SourceLoadGate
from test_autonomous_manifest_lab import FakeLane
class ComposedTest(unittest.TestCase):
    def fixture(self,mode="ok"):
        a,b=FakeLane(1,mode),FakeLane(20);lanes=[];manifest=[]
        for raw in (a,b):
            acct=hashlib.sha256(raw.preflight().encode()).hexdigest()
            rows=[{"id":i,"bytes":7,"rowSha256":digest_row(raw.src.row(i))} for i in raw.order];lanes.append({"accountDigest":acct,"rows":rows,"factory":lambda raw=raw:raw})
            manifest.extend({"account":acct,"ref":hashlib.sha256(canonical([r["id"],r["rowSha256"]])).hexdigest(),"bytes":r["bytes"]} for r in rows)
        p=Policy("synthetic-compose-0001",hashlib.sha256(canonical(manifest)).hexdigest(),tuple(x["accountDigest"] for x in lanes),4,28,3700,4600,5800)
        def evidence(_):return {"window":p.window,"manifest_hash":p.manifest_sha256,"keys_revoked":True,"gateway_absent":True,"port_closed":True,"rules_removed":True,"motor_unchanged":True,"verified":4,"pending":0}
        return a,b,p,lanes,evidence
    def invoke(self,d,p,l,e,s=None):
        load=SourceLoadGate(2048,1,5);sample={"sampledAt":1000,"availableMiB":4096,"loadPerCPU":0.1,"ioWaitPct":0,"swapIO":0,"postfixActive":True,"dovecotActive":True}
        return compose(d,p,l,load,lambda:sample,s or (lambda:False),e,clock=lambda:1000,mono=lambda:0)
    def test_exact_lifecycle_no_repeat(self):
        a,b,p,l,e=self.fixture()
        with tempfile.TemporaryDirectory() as d:
            o=self.invoke(d,p,l,e);self.assertEqual(o["verified"],4);self.assertEqual(o["status"],"WINDOW_LIMIT")
            lines=[json.loads(x) for x in (pathlib.Path(d)/("automated-"+p.window+".jsonl")).read_text().splitlines()];self.assertEqual([x["event"] for x in lines],["opened","verified_boundary","finished"])
            with self.assertRaises(FileExistsError):self.invoke(d,p,l,e)
            self.assertEqual(a.sent+b.sent,[1,2,20,21])
    def test_stop_before_send_and_no_false_completion(self):
        a,b,p,l,e=self.fixture()
        with tempfile.TemporaryDirectory() as d:
            o=self.invoke(d,p,l,lambda _:None,s=lambda:True);self.assertEqual(o["transferStatus"],"STOP_REQUESTED");self.assertEqual(o["status"],"CLEANUP_UNCONFIRMED");self.assertEqual(a.sent+b.sent,[])
    def test_independent_mismatch_and_ambiguity(self):
        a,b,p,l,e=self.fixture("after_commit")
        with tempfile.TemporaryDirectory() as d:
            o=self.invoke(d,p,l,e);self.assertEqual(o["status"],"RECONCILE_PENDING")
            with self.assertRaises(FileExistsError):self.invoke(d,p,l,e)
            self.assertEqual(a.sent,[1,2])
    def test_wrong_destination_account(self):
        a,b,p,l,e=self.fixture();l[0]["factory"]=lambda:FakeLane(1)
        original=l[0]["factory"]()
        original.preflight=lambda:"wrong-account"
        l[0]["factory"]=lambda:original
        with tempfile.TemporaryDirectory() as d:
            o=self.invoke(d,p,l,e)
            self.assertEqual(o["status"],"RECONCILE_PENDING");self.assertEqual(original.sent+b.sent,[])
    def test_manifest_hash_tamper(self):
        a,b,p,l,e=self.fixture();l[0]["rows"][0]["bytes"]=8
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(Exception):self.invoke(d,p,l,e)
            self.assertEqual(a.sent+b.sent,[])
if __name__=="__main__":unittest.main()
