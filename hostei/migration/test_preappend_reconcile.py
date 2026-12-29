import hashlib,hmac,json,sqlite3,unittest
from preappend_reconcile import source_rows,target_rows,archive
class Reconciliation(unittest.TestCase):
 def fixture(self):
  s,t=sqlite3.connect(":memory:"),sqlite3.connect(":memory:")
  s.execute("CREATE TABLE receipts (account TEXT,logical_folder TEXT,source_key TEXT,destination_id TEXT,size INTEGER,stamp INTEGER,sha TEXT,keywords TEXT,state TEXT)")
  t.execute("CREATE TABLE envelope (account TEXT,ref TEXT,meta TEXT,destination TEXT,state TEXT)")
  t.execute("CREATE TABLE imap_receipt (account TEXT,ref TEXT,before_state TEXT,uidvalidity TEXT,uid TEXT)")
  key=b"x"*32; aid="account-fixture"; a="fixture"
  for i in range(16):
   k=str(i); r=hmac.new(key,json.dumps((a,"INBOX",k),separators=(",",":")).encode(),hashlib.sha256).hexdigest()
   h=hashlib.sha256(k.encode()).hexdigest()
   s.execute("INSERT INTO receipts VALUES(?,?,?,NULL,?,0,?,'{}','pending')",(a,"INBOX",k,len(k),h))
   e={"ref":r,"sha256":h,"size":len(k)}
   t.execute("INSERT INTO envelope VALUES(?,?,?,NULL,'pending')",(aid,r,json.dumps(e)))
  s.execute("INSERT INTO receipts VALUES('other','INBOX','other',NULL,1,0,?,'{}','pending')",("a"*64,))
  t.execute("INSERT INTO envelope VALUES('other',?,'{}',NULL,'pending')",("a"*64,))
  s.commit();t.commit()
  d=source_rows(s,a,key)[1]; self.assertEqual(d,target_rows(t,aid)[1])
  p=dict(reason="verified TLS pin rejection before IMAP auth",before_count=0,after_count=0,folder_counts=[0,0,0,0,0],append_receipts=0,ingress_stopped=True,digest=d)
  return s,t,a,aid,key,p
 def test_exact(self):
  s,t,a,aid,k,p=self.fixture()
  self.assertEqual(archive(t,"target",aid,p),16);self.assertEqual(archive(s,"source",a,p,k),16)
  self.assertEqual(s.execute("SELECT count(*) FROM receipts").fetchone()[0],1)
  self.assertEqual(t.execute("SELECT count(*) FROM envelope").fetchone()[0],1)
  for db in (s,t):
   self.assertEqual(len(json.loads(db.execute("SELECT records FROM preappend_reconciliation").fetchone()[0])),16)
  with self.assertRaises(ValueError):archive(t,"target",aid,p)
 def test_negative_proofs(self):
  for patch in ({"after_count":1},{"folder_counts":[0,1]},{"ingress_stopped":False},{"append_receipts":1},{"digest":"0"*64},{"reason":"timeout"}):
   s,t,a,aid,k,p=self.fixture();p.update(patch)
   for db,side,identity,ref in ((s,"source",a,k),(t,"target",aid,None)):
    with self.assertRaises(ValueError):archive(db,side,identity,p,ref)
    self.assertFalse(db.execute("SELECT name FROM sqlite_master WHERE name='preappend_reconciliation'").fetchone())
 def test_append_reserved_even_without_uid(self):
  s,t,a,aid,k,p=self.fixture()
  t.execute("INSERT INTO imap_receipt VALUES(?,?,?,NULL,NULL)",(aid,"x","state"));t.commit()
  with self.assertRaises(ValueError):archive(t,"target",aid,p)
 def test_mismatched_digest(self):
  s,t,a,aid,k,p=self.fixture()
  t.execute("UPDATE envelope SET meta=json_set(meta,'$.size',2) WHERE account=?",(aid,));t.commit()
  with self.assertRaises(ValueError):archive(t,"target",aid,p)
if __name__=="__main__":unittest.main()
