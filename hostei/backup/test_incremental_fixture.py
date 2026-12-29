import io, pathlib,tempfile,unittest,sys,os
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from incremental_fixture import *

T="fixture-tenant"; C="crypto-v1"; NOW=1700000000
class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=pathlib.Path(self.tmp.name)
        self.active=FixtureStore(self.root/"active"); self.backup=FixtureStore(self.root/"backup")
        self.source=Reader(self.active,T);self.recovery=Reader(self.backup,T);self.writer=Writer(self.backup,T);self.retainer=Retainer(self.backup,T)
        self.a=Archive(self.root/"catalog.sqlite",T,C,self.source,self.writer,self.recovery,self.retainer)
    def tearDown(self):
        self.a.db.close();self.active.db.close();self.backup.db.close();self.tmp.cleanup()
    def put(self,k,data):return self.active.put(T,k,io.BytesIO(data))
    def checkpoint(self,id,t=NOW,**kw):return self.a.checkpoint(id,t,self.root,**kw)
    def verify(self,id,t=NOW):
        k,v,h=self.a.db.execute("SELECT manifest_key,manifest_version,sha FROM checkpoints WHERE id=?",(id,)).fetchone()
        return verify_checkpoint(self.recovery,T,C,k,v,h,t)
    def markers(self):return self.backup.db.execute("SELECT count(*) FROM objects WHERE key LIKE '%/COMPLETE.json'").fetchone()[0]
    def test_incremental_reuse_and_new_version(self):
        self.put("p/a",b"same");self.put("p/b",b"same")
        self.assertEqual({"new":2,"reused":0,"objects":2,"bytes":8},self.checkpoint("day1"))
        self.assertEqual(2,self.verify("day1")["objects"])
        rows=self.a.db.execute("SELECT dest_key,dest_version FROM registry").fetchall()
        self.assertEqual(2,len(rows))
        self.assertEqual({"new":0,"reused":2,"objects":2,"bytes":8},self.checkpoint("day2",NOW+DAY))
        for k,v in rows:self.assertEqual(NOW+31*DAY,self.recovery.inspect(k,v)[3])
        self.assertEqual(2,self.verify("day1",NOW+DAY)["objects"])
        self.assertEqual(2,self.verify("day2",NOW+DAY)["objects"])
        self.put("p/a",b"same") # a new source version is intentionally not reused
        self.put("p/c",b"new")
        self.assertEqual({"new":2,"reused":1,"objects":3,"bytes":11},self.checkpoint("day3",NOW+2*DAY))
        self.assertEqual(3,self.verify("day3",NOW+2*DAY)["objects"])
        self.assertEqual(3,self.markers())
        with self.assertRaises(Blocked):self.retainer.extend(*rows[0],NOW+DAY)
    def test_partial_recovery_and_changed_inventory(self):
        self.put("p/a",b"a");self.put("p/b",b"b")
        with self.assertRaises(Blocked):self.checkpoint("partial",fail_after=1)
        self.assertEqual(0,self.markers())
        self.assertEqual({"new":1,"reused":1,"objects":2,"bytes":2},self.checkpoint("retry"))
        self.assertEqual(2,self.verify("retry")["objects"])
        original=self.source.inspect
        changed=False
        def inspect(key,version):
            nonlocal changed
            if not changed:
                changed=True;self.put("p/c",b"new")
            return original(key,version)
        self.source.inspect=inspect
        with self.assertRaises(Blocked):self.checkpoint("changed",NOW+DAY)
        self.assertEqual(1,self.markers())
    def test_corruption_expired_and_retention_denial(self):
        self.put("p/a",b"a");self.checkpoint("day1")
        k,v=self.a.db.execute("SELECT dest_key,dest_version FROM registry").fetchone()
        # Retention denial must not publish a marker.
        old=self.retainer.extend
        self.retainer.extend=lambda *a: (_ for _ in ()).throw(Blocked("retention denied"))
        with self.assertRaises(Blocked):self.checkpoint("denied",NOW+DAY)
        self.retainer.extend=old
        self.assertEqual(1,self.markers())
        with self.assertRaises(Blocked):self.checkpoint("expired",NOW+31*DAY)
        row=self.backup.row(T,k,v);pathlib.Path(row[-1]).write_bytes(b"tampered")
        with self.assertRaises(Blocked):self.verify("day1")
        with self.assertRaises(Blocked):self.checkpoint("corrupt",NOW+DAY)
        self.assertEqual(1,self.markers())
    def test_missing_version_and_scope(self):
        self.put("p/a",b"a");self.checkpoint("day1")
        k,v=self.a.db.execute("SELECT dest_key,dest_version FROM registry").fetchone()
        with self.assertRaises(Blocked):self.recovery.inspect(k,"wrong-version")
        with self.assertRaises(Blocked):Archive(self.root/"wrong.sqlite","fixture-other",C,self.source,self.writer,self.recovery,self.retainer)
        with self.assertRaises(Blocked):Archive(self.root/"catalog.sqlite",T,"newcrypto",self.source,self.writer,self.recovery,self.retainer)
        # Simulated fixture I/O loss of exact version, not a remote delete.
        pathlib.Path(self.backup.row(T,k,v)[-1]).unlink()
        with self.assertRaises((Blocked,OSError)):self.verify("day1")
        with self.assertRaises((Blocked,OSError)):self.checkpoint("missing",NOW+DAY)
        self.assertEqual(1,self.markers())
    def test_large_stream_and_pages(self):
        f=self.root/"synthetic-large"
        with f.open("wb") as out:
            for _ in range(105):out.write(b"x"*BLOCK)
        with f.open("rb") as stream:self.active.put(T,"p/large",stream)
        for i in range(PAGE+1):self.put("p/small-"+str(i).zfill(5),b"x")
        result=self.checkpoint("paged")
        self.assertEqual(PAGE+2,result["objects"])
        self.assertGreater(result["bytes"],104151692)
        self.assertEqual(result["objects"],self.verify("paged")["objects"])
        self.assertEqual(2,self.backup.db.execute("SELECT count(*) FROM objects WHERE key LIKE '%/segment-%.jsonl' AND key NOT LIKE '%/segment-index.jsonl'").fetchone()[0])
if __name__=="__main__":unittest.main()
