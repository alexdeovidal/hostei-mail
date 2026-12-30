import io
import os
import tempfile
import time
import unittest
from raw_b2_transport import Hold
import raw_selected_uid_stream as u

MIB=1024*1024

class GuardedStream(io.BytesIO):
    def readline(self,n=-1):
        if not (0<n<=u.MAX_LINE+1):raise AssertionError("unbounded readline")
        return super().readline(n)
    def read(self,n=-1):
        if n!=1:raise AssertionError("unbounded read")
        return super().read(n)

def parse(data,selected,guard=lambda:True,size=None,deadline=None):
    return u.parse_stream(GuardedStream(data),len(data) if size is None else size,selected,guard,time.time()+20 if deadline is None else deadline)

class Fixture(unittest.TestCase):
    def test_small_stream_semantics(self):
        d=b"3 V17 N2 Gfixture\n1 W=4 :alpha:2,F\n9 :middle\n12 :omega\n"
        vv,nn,found=parse(d,[b"alpha:2,S",b"omega"])
        self.assertEqual((vv,nn,found),(17,13,{b"alpha:2,S":1,b"omega":12}))
        self.assertEqual(parse(d.replace(b"N2 ",b"N99 "),[b"middle"])[1],99)
        for bad in (
            b"2 V17 N2\n1 :a\n",
            b"3 V17 V18 N2\n1 :a\n",
            b"3 V17 N2\n2 :a\n1 :b\n",
            b"3 V17 N2\n1 :a\n1 :b\n",
            b"3 V17 N2\n4294967295 :a\n",
            b"3 V17 N2\n1 :a\n2 :a:2,F\n",
            b"3 V17 N2\n1 :a",
            b"3 V17 N2\n1 :a\r\n",
            b"3 V17 N2\n1 :a\x00\n",
            b"3 V17 N2\n1 :"+b"x"*(u.MAX_LINE+1)+b"\n",
            b"3 V17 N2\n1 :unselected\n",
        ):
            with self.assertRaises(Hold):parse(bad,[b"a"])
        with self.assertRaises(Hold):parse(d,[b"alpha:2,F",b"alpha:2,S"])
        with self.assertRaises(Hold):parse(d,[b"alpha"],size=len(d)-1)
        with self.assertRaises(Hold):parse(d,[b"alpha"],size=len(d)+1)
        with self.assertRaises(Hold):parse(d,[b"alpha"],guard=lambda:False)
        with self.assertRaises(Hold):parse(d,[b"alpha"],deadline=time.time()-1)

    def make_large(self,root):
        os.mkdir(os.path.join(root,"cur"),0o700)
        os.mkdir(os.path.join(root,"new"),0o700)
        os.mkdir(os.path.join(root,"tmp"),0o700)
        uidlist=os.path.join(root,"dovecot-uidlist")
        selected={1:b"first",70000:b"selected-middle",140000:b"last"}
        names={}
        with open(uidlist,"wb") as f:
            f.write(b"3 V170 N3 Gsynthetic\n")
            for i in range(1,140001):
                name=selected.get(i,b"synthetic-%08d-"%i+b"x"*105)
                f.write(str(i).encode("ascii")+b" W=9 :"+name+b"\n")
                if i in selected:names[i]=name
        size=os.stat(uidlist).st_size
        self.assertGreater(size,16*MIB);self.assertLessEqual(size,20*MIB)
        entries=[]
        for i in (1,70000,140000):
            name=names[i]+b":2,S"
            p=(b"new/" if i==1 else b"cur/")+name
            full=os.fsencode(root)+b"/"+p
            with open(full,"wb") as f:f.write(b"synthetic")
            s=os.stat(full)
            entries.append({"path":p,"device":s.st_dev,"inode":s.st_ino,"bytes":s.st_size,"mtime_ns":s.st_mtime_ns})
        return uidlist,entries,size

    def test_legacy_large_selected_lookup(self):
        with tempfile.TemporaryDirectory() as root:
            path,rows,size=self.make_large(root)
            before=u.pin(os.stat(path));events=[]
            def guard():
                events.append(1);return True
            out=u.lookup(root,b"",rows,guard,time.time()+30)
            self.assertEqual(out["uidvalidity"],170)
            self.assertEqual(out["next_uid_lower_bound"],140001)
            self.assertEqual([x["uid"] for x in out["entries"]],[1,70000,140000])
            self.assertEqual(u.pin(os.stat(path)),before)
            # 64KiB checkpoints must occur repeatedly, not just at entry/exit.
            self.assertGreaterEqual(len(events),size//u.GUARD_BYTES)
            self.assertEqual(out["uidlist_stat"],before)
            print("PASS synthetic UIDLIST bytes=%d selected=3 checkpoints=%d"%(size,len(events)))

    def test_large_guard_oversize_disappearance_and_stat(self):
        with tempfile.TemporaryDirectory() as root:
            path,rows,size=self.make_large(root)
            calls=[0]
            def abort():
                calls[0]+=1;return calls[0]<20
            with self.assertRaises(Hold):u.lookup(root,b"",rows,abort,time.time()+30)
            self.assertEqual(calls[0],20)
            # Disappearance of UIDLIST during pinned stream must fail, even if
            # old open fd still reads successfully. No source path rebinding.
            calls[0]=0;gone=path+".gone"
            def disappear():
                calls[0]+=1
                if calls[0]==20:os.rename(path,gone)
                return True
            with self.assertRaises(Hold):u.lookup(root,b"",rows,disappear,time.time()+30)
            os.rename(gone,path)
            calls[0]=0;selected=os.fsencode(root)+b"/"+rows[-1]["path"];other=selected+b".gone"
            def selected_disappear():
                calls[0]+=1
                if calls[0]==20:os.rename(selected,other)
                return True
            with self.assertRaises(Hold):u.lookup(root,b"",rows,selected_disappear,time.time()+30)
            os.rename(other,selected)
            wrong=dict(rows[0],inode=rows[0]["inode"]+1)
            with self.assertRaises(Hold):u.lookup(root,b"",[wrong],lambda:True,time.time()+30)
            os.rename(path,gone);os.symlink(gone,path)
            with self.assertRaises(Hold):u.lookup(root,b"",rows,lambda:True,time.time()+30)
            os.unlink(path);os.rename(gone,path)
            with open(path,"r+b") as f:f.truncate(u.LOOKUP_CAP+1)
            with self.assertRaises(Hold):u.lookup(root,b"",rows,lambda:True,time.time()+30)
            print("PASS guard abort, source disappearance, candidate stat, symlink and >20MiB refusal")

if __name__=="__main__":unittest.main()
