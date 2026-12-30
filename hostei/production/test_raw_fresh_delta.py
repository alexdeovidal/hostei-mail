import os,tempfile,time,sqlite3,stat,unittest
from raw_fresh_delta import inventory,folder_chunks,Hold
from raw_recent_segments import db_open

class Fresh(unittest.TestCase):
 def setUp(self):
    self.t=tempfile.TemporaryDirectory();b=self.t.name;os.chmod(b,0o700)
    self.root=os.path.join(b,"mail");os.mkdir(self.root,0o700);self.account=os.path.join(self.root,"one");os.mkdir(self.account,0o700)
    for sub in ("cur","new","tmp"):os.mkdir(os.path.join(self.account,sub),0o700)
    self.child=os.path.join(self.account,".Archive");os.mkdir(self.child,0o700)
    for sub in ("cur","new","tmp"):os.mkdir(os.path.join(self.child,sub),0o700)
    self.now=time.time_ns() if hasattr(time,"time_ns") else int(time.time()*1000000000)
    self.cut=self.now-3600*1000000000
    self.a=os.path.join(self.account,"cur","1700000000.a:2,S");self.b=os.path.join(self.account,"new","1700000001.b");self.c=os.path.join(self.account,"new","1700000002.c")
    for p in (self.a,self.b,self.c):
        with open(p,"wb") as f:f.write(b"synthetic message body not read")
    with open(os.path.join(self.account,"dovecot-uidlist"),"wb") as f:f.write(b"3 V77 N1\n7 :1700000000.a:2,F\n8 :1700000001.b\n")
    with open(os.path.join(self.child,"dovecot-uidlist"),"wb") as f:f.write(b"3 V88 N1\n")
    self.db=os.path.join(b,"historic.db");c=sqlite3.connect(self.db);os.chmod(self.db,0o600)
    c.execute("CREATE TABLE source_index(relative_path TEXT PRIMARY KEY,logical_folder TEXT NOT NULL,message_key TEXT NOT NULL,storage_state TEXT NOT NULL,size_bytes INTEGER NOT NULL,mtime_ns INTEGER NOT NULL,inode INTEGER NOT NULL,device INTEGER NOT NULL)")
    s=os.stat(self.a);c.execute("INSERT INTO source_index VALUES(?,?,?,?,?,?,?,?)",("one/cur/1700000000.a:2,F","one","1700000000.a","cur",s.st_size,s.st_mtime_ns,s.st_ino,s.st_dev));c.commit();c.close()
 def tearDown(self):self.t.cleanup()
 def inv(self,baseline={}):return inventory(self.root,["one"],self.cut,baseline,lambda:True,time.monotonic()+30)
 def test_delta_metadata_only(self):
    r=self.inv({"one/.Gone":{}})
    self.assertEqual(len(r["folders"]),2);self.assertEqual(r["missing_historical_folders_validation_only"],["one/.Gone"])
    pins={x["folder"]:x["pin"] for x in r["folders"]};self.assertTrue(all(x["changed"] for x in r["folders"]))
    c=db_open(self.db)
    try:
        out=list(folder_chunks(self.root,"one",pins["one"],c,self.cut,lambda:True,time.monotonic()+30))
        self.assertEqual(out[-1]["status"],"FOLDER_STABLE_METADATA_COMPLETE")
        self.assertFalse(out[-1]["global_complete"])
        rows=[y for x in out for y in x["selected"]]
        self.assertEqual({x["classification"] for x in rows},{"metadata_delta","new","validation_only_unassigned_uid"})
        self.assertEqual(out[-1]["uidvalidity"],77);self.assertEqual(out[-1]["uidnext_lower_bound"],9)
        self.assertEqual(len(rows),3)
        empty=list(folder_chunks(self.root,"one/.Archive",pins["one/.Archive"],c,self.cut,lambda:True,time.monotonic()+30))
        self.assertEqual(empty[-1]["total_names"],0)
        hints=list(folder_chunks(self.root,"one",pins["one"],c,self.cut,lambda:True,time.monotonic()+30,hint_only=True))
        self.assertEqual(hints[-1]["status"],"FOLDER_HINT_PARTIAL")
        self.assertEqual(hints[-1]["selected"],[])
    finally:c.close()
 def test_first_wave_stat_cap(self):
    for i in range(80):
        p=os.path.join(self.account,"new",str(int(self.now/1000000000))+".wave"+str(i))
        with open(p,"wb") as w:w.write(b"synthetic")
    r=self.inv();pin=next(x["pin"] for x in r["folders"] if x["folder"]=="one");c=db_open(self.db)
    try:
        out=list(folder_chunks(self.root,"one",pin,c,self.cut,lambda:True,time.monotonic()+30,hint_only=True,first_wave=True))
        self.assertEqual(len(out),1);self.assertEqual(out[0]["status"],"FOLDER_BOUNDED_PARTIAL")
        self.assertEqual(out[0]["stats"],64);self.assertLessEqual(out[0]["names"],8192)
        self.assertFalse(out[0]["global_complete"]);self.assertEqual(len(out[0]["selected"]),64)
    finally:c.close()
 def test_legacy_filesystem_encoding_fail_closed(self):
    raw=os.fsencode(self.account)+b"/.\xc3\xa7"
    os.mkdir(raw,0o700)
    for sub in (b"cur",b"new",b"tmp"):os.mkdir(raw+b"/"+sub,0o700)
    if os.fsdecode(b"\xc3\xa7")=="\u00e7":
        out=self.inv()
        self.assertEqual(sum(x["noncanonical_folder_validation_only"] for x in out["folders"]),1)
    else:
        with self.assertRaisesRegex(Hold,"non_utf8_component"):self.inv()
    bad=os.fsencode(self.account)+b"/.\xff";os.mkdir(bad,0o700)
    with self.assertRaisesRegex(Hold,"non_utf8_component"):self.inv()
    self.assertTrue(os.path.isdir(bad));self.assertTrue(os.path.isdir(raw))
 def test_guard_and_folder_drift(self):
    r=self.inv();pin=next(x["pin"] for x in r["folders"] if x["folder"]=="one");c=db_open(self.db)
    try:
        with self.assertRaises(Hold):list(folder_chunks(self.root,"one",pin,c,self.cut,lambda:False,time.monotonic()+30))
        os.rename(self.a,self.a+":extra")
        with self.assertRaises(Hold):list(folder_chunks(self.root,"one",pin,c,self.cut,lambda:True,time.monotonic()+30))
    finally:c.close()
 def test_duplicate_and_symlink(self):
    p=os.path.join(self.account,"new","1700000000.a:2,R")
    with open(p,"wb") as f:f.write(b"duplicate")
    r=self.inv();pin=next(x["pin"] for x in r["folders"] if x["folder"]=="one");c=db_open(self.db)
    try:
        with self.assertRaises(Hold):list(folder_chunks(self.root,"one",pin,c,self.cut,lambda:True,time.monotonic()+30))
    finally:c.close()
    os.symlink(self.child,os.path.join(self.account,".symlink"))
    with self.assertRaises(Hold):self.inv()
if __name__=="__main__":unittest.main()
