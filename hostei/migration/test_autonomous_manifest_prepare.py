import hashlib,sqlite3,pathlib,tempfile,unittest,os
from source_stream_contract import Source
from autonomous_manifest_prepare import derive
class Prepare(unittest.TestCase):
    def fixture(self,d,spam=False):
        p=pathlib.Path(d);r=p/"mail";r.mkdir();idx=p/"index";db=sqlite3.connect(idx)
        db.execute("create table checkpoint(domain text,status text)");db.execute("insert into checkpoint values('fixture.example','INVENTORIED_ONLY')")
        db.execute("create table source_index(relative_path text,logical_folder text,message_key text,storage_state text,size_bytes int,mtime_ns int,inode int,device int)")
        lanes=[];roots=[]
        for a in ("alice","bob"):
            f=a+"/.Spam" if spam and a=="alice" else a
            for state in ("cur","new"):(r/f/state).mkdir(parents=True)
            path=r/f/"cur"/"message:2,S";path.write_bytes(b"synthetic");s=path.stat();roots.append(path)
            relative=str(path.relative_to(r));db.execute("insert into source_index values(?,?,?,?,?,?,?,?)",(relative,f,"message","cur",s.st_size,s.st_mtime_ns,s.st_ino,s.st_dev))
        db.commit();db.close()
        for a in ("alice","bob"):
            f=a+"/.Spam" if spam and a=="alice" else a
            src=Source(r,idx,"fixture.example",{a});j=sqlite3.connect(":memory:");j.execute("create table receipts(account text,logical_folder text,source_key text,state text)")
            lanes.append({"account":a,"accountId":"target-"+a,"source":src,"journal":j,"boxes":{f:"folder-"+a},"custom":{}})
        return lanes,roots,r
    def test_exact_snapshot_excludes_new(self):
        with tempfile.TemporaryDirectory() as d:
            l,paths,root=self.fixture(d);(root/"bob"/"new"/"delta").write_bytes(b"new synthetic delta")
            m=derive("fixture-window-012345",l,2,18,[(1,9),(1,9)])
            self.assertEqual([len(x["rows"]) for x in m["lanes"]],[1,1]);self.assertEqual(sum(x["rows"][0]["bytes"] for x in m["lanes"]),18)
    def test_drift_spam_or_wrong_cap(self):
        with tempfile.TemporaryDirectory() as d:
            l,paths,root=self.fixture(d);paths[0].write_bytes(b"changed")
            with self.assertRaises(Exception):derive("fixture-window-012345",l,2,18,[(1,9),(1,9)])
        with tempfile.TemporaryDirectory() as d:
            l,paths,root=self.fixture(d,spam=True)
            with self.assertRaises(Exception):derive("fixture-window-012345",l,2,18,[(1,9),(1,9)])
        with tempfile.TemporaryDirectory() as d:
            l,paths,root=self.fixture(d)
            with self.assertRaises(Exception):derive("fixture-window-012345",l,1,9,[(1,9),(1,9)])
if __name__=="__main__":unittest.main()
