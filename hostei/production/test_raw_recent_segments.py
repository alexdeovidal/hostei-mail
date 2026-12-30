import hashlib,json,os,sqlite3,stat,subprocess,tempfile,time,unittest
from raw_recent_segments import Chain,Hold,canonical,db_open,identify,row_digest,segment,sha
from raw_recent_custody import Custody,private_read

class Fixture(unittest.TestCase):
 def setUp(self):
    self.temp=tempfile.TemporaryDirectory();self.b=self.temp.name
    os.chmod(self.b,0o700);self.p=os.path.join(self.b,"index.sqlite")
    c=sqlite3.connect(self.p);os.chmod(self.p,0o600)
    c.execute("CREATE TABLE source_index(relative_path TEXT PRIMARY KEY,logical_folder TEXT NOT NULL,message_key TEXT NOT NULL,storage_state TEXT NOT NULL,size_bytes INTEGER NOT NULL,mtime_ns INTEGER NOT NULL,inode INTEGER NOT NULL,device INTEGER NOT NULL)")
    c.execute("CREATE TABLE checkpoint(started_utc INTEGER,completed_utc INTEGER,indexed_count INTEGER,source_bytes INTEGER,largest_file INTEGER,raced_files INTEGER,status TEXT)")
    self.snap=1700000000;self.now=self.snap+3600;self.wl=["one","two"];self.ret=["retired"]
    self.rows=[]
    for rid,acct,key,n,age in [(1,"one","a",20,10),(2,"two","b",40,3600),(5,"retired","c",70,10),(9,"one","d",90,90000),(10,"two","e",40*1024*1024,20)]:
        row=[acct+"/cur/"+key+":2,S",acct,key,"cur",n,(self.snap-age)*1000000000,rid,10]
        self.rows.append((rid,row));c.execute("INSERT INTO source_index(rowid,relative_path,logical_folder,message_key,storage_state,size_bytes,mtime_ns,inode,device) VALUES(?,?,?,?,?,?,?,?,?)",[rid]+row)
    c.execute("INSERT INTO checkpoint VALUES(?,?,?,?,?,?,?)",(self.snap-300,self.snap,len(self.rows),sum(r[1][4] for r in self.rows),40*1024*1024,0,"INVENTORIED_ONLY"))
    c.commit();c.close()
    c=db_open(self.p)
    self.plan=identify(self.p,c,self.wl,self.snap,self.now,chunk=4,retired=self.ret);c.close()
 def tearDown(self):self.temp.cleanup()
 def seg(self,start,health=lambda:True):
    return segment(self.p,self.plan,self.wl,start,health,time.monotonic()+30,retired=self.ret)
 def test_restart_and_exact_chain(self):
    a=self.seg(1);b=self.seg(5);c=self.seg(9)
    self.assertEqual([x["id"] for x in a["selected"]],[1,2])
    self.assertEqual(b["retired_excluded"],1);self.assertEqual(b["selected"],[])
    self.assertEqual(c["deferred_v4"],1);self.assertEqual(c["selected"],[])
    self.assertEqual(sum(x["records"] for x in (a,b,c)),5)
    self.assertEqual(a["selected"][0]["rowSha256"],row_digest(self.rows[0][1]))
    self.assertEqual(a["recent"]["snapshot_24h"],[2,60,0,0])
    # Actual controller custody CMS test, no plaintext artifact persisted.
    key=os.path.join(self.b,"k.pem");cert=os.path.join(self.b,"c.pem")
    q=subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=synthetic","-keyout",key,"-out",cert],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    self.assertEqual(q.returncode,0);os.chmod(key,0o600);os.chmod(cert,0o600)
    store=os.path.join(self.b,"custody");os.mkdir(store,0o700)
    custody=Custody(store,cert,hashlib.sha256(private_read(cert,65536)).hexdigest())
    chain=Chain(self.plan);r=chain.adopt(a,custody.persist_segment,custody.persist_receipt)
    rec=custody.recover(1,"receipt",key)
    self.assertEqual(rec,r);self.assertEqual(custody.recover(1,"segment",key,r["ciphertext_sha256"]),a)
    # Simulated controller restart only reloads encrypted receipt, no source re-read.
    restarted=Chain(self.plan,[rec])
    self.assertEqual(restarted.next,5)
    with self.assertRaises(Hold):restarted.adopt(a,custody.persist_segment,custody.persist_receipt)
    rb=restarted.adopt(b,custody.persist_segment,custody.persist_receipt)
    rc=restarted.adopt(c,custody.persist_segment,custody.persist_receipt)
    self.assertTrue(restarted.complete())
    self.assertEqual(len(os.listdir(store)),6)
    with self.assertRaises(Hold):Chain(self.plan,[r,dict(rb,previous_sha256="f"*64)])
    with self.assertRaises(Hold):custody.recover(1,"segment",key,"f"*64)
 def test_guard_abort_drift_and_cap(self):
    with self.assertRaises(Hold):self.seg(1,lambda:False)
    with self.assertRaises(Hold):self.seg(2)
    with self.assertRaises(Hold):segment(self.p,self.plan,["one"],1,lambda:True,time.monotonic()+30,retired=self.ret)
    s=os.stat(self.p);os.utime(self.p,ns=(s.st_atime_ns,s.st_mtime_ns+1))
    with self.assertRaises(Hold):self.seg(1)
 def test_persist_failure_never_advance(self):
    a=self.seg(1);ch=Chain(self.plan)
    with self.assertRaises(Hold):ch.adopt(a,lambda n,b:hashlib.sha256(b).hexdigest(),lambda r:False)
    self.assertEqual(ch.next,1)
    self.assertEqual(ch.entries,[])
    with self.assertRaises(Hold):ch.complete()
if __name__=="__main__":unittest.main()
