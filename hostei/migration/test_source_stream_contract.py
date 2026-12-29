import hashlib,io,os,pathlib,sqlite3,tempfile,unittest
from source_stream_contract import *
class TestSource(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.root=pathlib.Path(self.t.name)/"source";(self.root/"one"/"new").mkdir(parents=True)
  self.file=self.root/"one"/"new"/"m1";self.raw=b"Subject: synthetic\r\n\r\n"+b"x"*BLOCK;self.file.write_bytes(self.raw)
  self.index=pathlib.Path(self.t.name)/"index.sqlite";c=sqlite3.connect(self.index)
  c.execute("CREATE TABLE checkpoint(domain,status)");c.execute("INSERT INTO checkpoint VALUES('fixture.example','INVENTORIED_ONLY')")
  c.execute("CREATE TABLE source_index(relative_path TEXT PRIMARY KEY,logical_folder,message_key,storage_state,size_bytes,mtime_ns,inode,device)")
  s=self.file.stat();c.execute("INSERT INTO source_index VALUES(?,?,?,?,?,?,?,?)",("one/new/m1","one","m1","new",s.st_size,s.st_mtime_ns,s.st_ino,s.st_dev));c.commit();c.close()
  self.src=Source(self.root,self.index,"fixture.example",{"one"})
 def tearDown(self):self.src.db.close();self.t.cleanup()
 def send(self,r):
  out=io.BytesIO();self.src.serve(io.BytesIO(line(r)),out);out.seek(0);return out
 def test_page_and_read(self):
  p=json.loads(self.send({"op":"page","cursor":0,"limit":1}).readline());self.assertEqual(1,len(p["records"]))
  self.assertEqual("one",p["records"][0]["folder"])
  data=io.BytesIO();rid,n,sha=read_record(self.send({"op":"read","id":1}),data.write);self.assertEqual((1,len(self.raw),hashlib.sha256(self.raw).hexdigest()),(rid,n,sha));self.assertEqual(self.raw,data.getvalue())
 def test_denial(self):
  for req in ({"op":"read","path":"/etc/passwd"},{"op":"read","id":0},{"op":"page","cursor":0,"limit":99999},{"op":"shell","command":"id"}):
   self.assertIn("error",json.loads(self.send(req).readline()))
  self.file.unlink(); self.file.symlink_to("/etc/passwd");self.assertIn("error",json.loads(self.send({"op":"read","id":1}).readline()))
 def test_source_drift(self):
  self.file.write_bytes(self.raw+b"changed");self.assertIn("error",json.loads(self.send({"op":"read","id":1}).readline()))
 def test_truncated_and_wrong_sha(self):
  with self.assertRaises(Denied):read_record(io.BytesIO(line({"size":5,"id":1})+b"abc"),lambda x:None)
  with self.assertRaises(Denied):read_record(io.BytesIO(line({"size":3,"id":1})+b"abc"+line({"sha256":"bad","ok":True})),lambda x:None)
if __name__=="__main__":unittest.main()
