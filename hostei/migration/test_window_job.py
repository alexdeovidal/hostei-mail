import sqlite3,unittest
from window_job import batches,check_counts
from indexed_jmap_runner import schema
class Source:
 def __init__(self):
  self.db=sqlite3.connect(":memory:")
  self.db.execute("CREATE TABLE source_index(relative_path,logical_folder,message_key,storage_state,size_bytes,mtime_ns,inode,device)")
  for p,k,size in (("alice/new/a","a",5),("alice/cur/b:2,S","b",8),("alice/cur/c:2,T","c",3),("alice/new/d","d",50_000_001),("alice/new/e","e",0),("bob/new/z","z",3)):
   self.db.execute("INSERT INTO source_index VALUES(?,?,?,?,?,?,?,?)",(p,p.split("/")[0],k,p.split("/")[1],size,1,1,1))
  self.db.commit()
 def row(self,rid):return self.db.execute("SELECT * FROM source_index WHERE rowid=?",(rid,)).fetchone()
class Mock:
 def __init__(self,rows):self.rows=rows
 def call(self,name,args):return {"list":self.rows}
class Tests(unittest.TestCase):
 def fixture(self):
  s=Source();j=sqlite3.connect(":memory:");schema(j)
  c={"account":"alice","boxes":{"alice":"A"},"custom":{},"maxItems":64,"targetBytes":10}
  return s,j,c
 def test_durable_and_deferrals(self):
  s,j,c=self.fixture()
  j.execute("INSERT INTO receipts VALUES('alice','alice','a','m',5,1,'h','{}','verified')");j.commit()
  out=list(batches(s,j,c))
  self.assertEqual(out,[([2],8,None),([],0,{"deleted_or_passed":1,"oversize":1,"empty":1})])
 def test_pending(self):
  s,j,c=self.fixture();j.execute("INSERT INTO receipts VALUES('alice','alice','a',NULL,5,1,'h','{}','pending')");j.commit()
  with self.assertRaises(Exception):list(batches(s,j,c))
 def test_folder_counts(self):
  s,j,c=self.fixture();j.execute("INSERT INTO receipts VALUES('alice','alice','a','m',5,1,'h','{}','verified')");j.commit()
  check_counts(Mock([{"id":"A","totalEmails":1},{"id":"B","totalEmails":0}]),j,"alice",c["boxes"])
  with self.assertRaises(Exception):check_counts(Mock([{"id":"A","totalEmails":0},{"id":"B","totalEmails":1}]),j,"alice",c["boxes"])
if __name__=="__main__":unittest.main()
