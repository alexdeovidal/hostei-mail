import os,pathlib,tempfile,unittest,sys,sqlite3,hashlib,copy
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from maildir_stream_fixture import *

class TestStream(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.root=pathlib.Path(self.tmp.name)/"source";self.root.mkdir()
        self.job={"domain":"batch.example","destination":"fixture://isolated","image":IMAGE,"job_id":"streaming-001","mailboxes":[]}
        for n,scheme in [("one","sha512-crypt"),("two","md5-crypt")]:
            self.job["mailboxes"].append({"address":n+"@batch.example","directory":n,"scheme":scheme,"folders":[{"name":"INBOX","directory":"inbox","subscribed":True,"keywords":{"a":"customer"}},{"name":"Sent","directory":"sent","subscribed":False,"keywords":{}}]})
            for folder in ("inbox","sent"):
                for where in ("new","cur"): (self.root/n/folder/where).mkdir(parents=True)
        self.path=pathlib.Path(self.tmp.name)/"dest.sqlite"
        self.target=FixtureTarget(self.path,inspect_job(self.job))
        self.raw=b"From: fixture@example.invalid\r\nTo: target@example.invalid\r\nSubject: synthetic\r\n\r\n"+b"x"*(8*BLOCK)
        for n in ("one","two"):
            self.write(n,"new","duplicate1",self.raw)
            self.write(n,"cur","duplicate2:2,S",self.raw)
    def tearDown(self):
        self.target.close();self.tmp.cleanup()
    def write(self,n,where,name,body):
        p=self.root/n/"inbox"/where/name;p.write_bytes(body);os.utime(p,(1700000000,1700000000));return p
    def reopen(self):
        self.target.close();self.target=FixtureTarget(self.path,inspect_job(self.job))
    def test_stream_resume_delta(self):
        with self.assertRaises(Rejected):run(self.root,self.job,self.target,crash=True)
        self.assertEqual(0,len(self.target.keys()))
        self.reopen()
        self.assertEqual({"new":4},run(self.root,self.job,self.target))
        self.assertEqual(4,len(self.target.keys()))
        self.assertEqual(4,self.target.db.execute("SELECT count(*) FROM folders").fetchone()[0])
        expected=hashlib.sha256(self.raw).hexdigest()
        self.assertEqual([(expected,4)],self.target.db.execute("SELECT sha,count(*) FROM objects GROUP BY sha").fetchall())
        self.reopen()
        self.assertEqual({"same":4},run(self.root,self.job,self.target))
        old=self.root/"one"/"inbox"/"new"/"duplicate1"
        old.rename(self.root/"one"/"inbox"/"cur"/"duplicate1:2,Sa")
        self.write("two","new","delta",b"Subject: delta\r\n\r\nnew")
        self.assertEqual({"flags":1,"same":3,"new":1},run(self.root,self.job,self.target))
        self.assertEqual({"same":5},run(self.root,self.job,self.target))
        self.target.verify()
        self.assertEqual(5,len(self.target.keys()))
    def test_fail_closed_unknown_and_scope(self):
        bad=copy.deepcopy(self.job);bad["mailboxes"][1]["scheme"]="unknown"
        with self.assertRaises(Rejected):run(self.root,bad,self.target)
        bad=copy.deepcopy(self.job);bad["mailboxes"][1]["address"]="two@outside.example"
        with self.assertRaises(Rejected):run(self.root,bad,self.target)
        self.assertEqual(0,len(self.target.keys()))
    def test_deletion_and_corruption(self):
        run(self.root,self.job,self.target)
        p=self.root/"one"/"inbox"/"new"/"duplicate1";p.unlink()
        with self.assertRaises(Rejected):run(self.root,self.job,self.target)
        self.assertEqual(4,len(self.target.keys()))
        self.target.db.execute("UPDATE objects SET raw=zeroblob(size) WHERE id=1");self.target.db.commit()
        with self.assertRaises(Rejected):self.target.verify()
    def test_symlink_and_size(self):
        p=self.root/"one"/"inbox"/"new"/"link";p.symlink_to(self.root/"one"/"inbox"/"new"/"duplicate1")
        with self.assertRaises((Rejected,OSError)):run(self.root,self.job,self.target)
        p.unlink()
        p=self.root/"one"/"inbox"/"new"/"oversize"
        with p.open("wb") as f:f.truncate(MAX+1)
        with self.assertRaises(Rejected):run(self.root,self.job,self.target)
        self.assertEqual(0,len(self.target.keys()))
    def test_large_mime_local_only(self):
        path=self.root/"one"/"inbox"/"new"/"large"
        with path.open("wb") as f:
            f.write(b"Subject: synthetic large\r\n\r\n")
            for i in range(105): f.write(b"z"*BLOCK)
        os.utime(path,(1700000000,1700000000))
        self.assertEqual({"new":5},run(self.root,self.job,self.target))
        self.target.verify()
        self.assertGreater(self.target.db.execute("SELECT max(size) FROM objects").fetchone()[0],104_151_692)
    def test_wrong_pin(self):
        pin=inspect_job(self.job);pin["destination"]="fixture://other"
        with self.assertRaises(Rejected):FixtureTarget(self.path,pin)

if __name__=="__main__":unittest.main()
