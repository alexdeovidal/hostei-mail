import copy, pathlib, sys, unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from batch_fixture import *

def fixture():
    job={"domain":"pilot.example","destination":"fixture://dedicated-target","image":IMAGE,"job_id":"fixture-0001"}
    def m(ch, flags=[]): return {"sha256":ch*64,"date":"2026-01-01T00:00:00Z","flags":flags}
    def a(addr,secret): return {"address":addr+"@pilot.example","verifier":secret,"folders":{"INBOX":{"subscribed":True,"messages":[m("a"),m("a"),m("b",["\\Seen"])]},"Sent":{"subscribed":False,"messages":[]}}}
    # invented format-shaped, not genuine password verifiers; actual auth covered in separate CI.
    src={"synthetic":True,"domain":job["domain"],"accounts":[a("one","{SHA512-CRYPT}$6$salt$"+"x"*86),a("two","{MD5-CRYPT}$1$salt$"+"y"*22)],"aliases":[{"address":"team@pilot.example","target":"one@pilot.example"}]}
    dst={k:job[k] for k in ("destination","image","job_id")}|{"accounts":{},"aliases":{}}
    return job,src,dst

class TestBatch(unittest.TestCase):
    def test_multi_account_delta(self):
        j,s,d=fixture(); p=prepare(j,s,d)
        self.assertEqual((2,2,4,6),(p["mailboxes"],p["compatible"],p["folders"],p["messages"]))
        self.assertNotIn("salt",json.dumps(p))
        d=apply_fixture(j,s,d,p["plan_sha256"]); self.assertEqual(2,len(d["accounts"]))
        self.assertEqual(d,apply_fixture(j,s,d,prepare(j,s,d)["plan_sha256"]))
        s["accounts"][0]["folders"]["INBOX"]["messages"].append({"sha256":"c"*64,"date":"2026-01-02T00:00:00Z","flags":["custom"]})
        s["accounts"][0]["folders"]["INBOX"]["messages"][2]["flags"]=["\\Seen","\\Flagged","customer"]
        d2=apply_fixture(j,s,d,prepare(j,s,d)["plan_sha256"])
        self.assertEqual(4,len(d2["accounts"]["one@pilot.example"]["folders"]["INBOX"]["messages"]))
        self.assertEqual(d2,apply_fixture(j,s,d2,prepare(j,s,d2)["plan_sha256"]))
    def test_unsupported_no_partial(self):
        j,s,d=fixture(); s["accounts"][1]["verifier"]="unsupported-format"
        p=prepare(j,s,d); self.assertEqual(1,p["unsupported"]);self.assertEqual("BLOCKED_UNSUPPORTED",p["status"])
        with self.assertRaises(Rejected): apply_fixture(j,s,d,p["plan_sha256"])
        self.assertEqual({},d["accounts"])
    def test_scope_pin_conflicts(self):
        j,s,d=fixture(); bad=copy.deepcopy(s);bad["accounts"][0]["address"]="one@outside.example"
        with self.assertRaises(Rejected):prepare(j,bad,d)
        bad=copy.deepcopy(s);bad["aliases"][0]["target"]="external@outside.example"
        with self.assertRaises(Rejected):prepare(j,bad,d)
        bad=copy.deepcopy(d);bad["destination"]="fixture://different"
        with self.assertRaises(Rejected):prepare(j,s,bad)
        p=prepare(j,s,d);d=apply_fixture(j,s,d,p["plan_sha256"])
        d["accounts"]["one@pilot.example"]["job_id"]="different"
        with self.assertRaises(Rejected):prepare(j,s,d)
    def test_stale_or_destructive_delta(self):
        j,s,d=fixture(); p=prepare(j,s,d); d=apply_fixture(j,s,d,p["plan_sha256"])
        with self.assertRaises(Rejected):apply_fixture(j,s,d,p["plan_sha256"])
        bad=copy.deepcopy(s);bad["accounts"][0]["folders"]["INBOX"]["messages"].pop()
        with self.assertRaises(Rejected):apply_fixture(j,bad,d,prepare(j,bad,d)["plan_sha256"])
        bad=copy.deepcopy(s);bad["accounts"][0]["folders"]["INBOX"]["messages"][0]["flags"]=["\\Flagged"]
        with self.assertRaises(Rejected):apply_fixture(j,bad,d,prepare(j,bad,d)["plan_sha256"])
    def test_invalid_hash(self):
        self.assertIsNone(norm_hash("{SHA512-CRYPT}$6$bad-salt$"+"x"*86))
        self.assertIsNone(norm_hash("{MD5-CRYPT}$1$toolongsalt$"+"x"*22))
        self.assertIsNone(norm_hash("{SHA512-CRYPT}$1$salt$"+"x"*22))

if __name__=="__main__": unittest.main()
