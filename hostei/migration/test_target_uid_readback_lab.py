import sqlite3,time,unittest
from native_baseline_lab import receipt_rows,readback_expected,canonical
from target_uid_readback_lab import attest,prior_pin
from envelope_receiver import schema as gateway_schema
from test_native_baseline_lab import Client,db,add
from source_stream_contract import Denied

def gateway_add(g,row,ref):
    meta={"ref":ref,**{k:row[k] for k in ("sha256","size","mailboxId","keywords","receivedAt")}}
    g.execute("INSERT INTO envelope VALUES(?,?,?,?,?)",(row["targetAccount"],ref,canonical(meta).decode("ascii"),row["receiptId"],"verified"))
    g.execute("INSERT INTO imap_receipt VALUES(?,?,?,?,?)",(row["targetAccount"],ref,"old-state",row["uidvalidity"],row["uid"]))
    g.commit()

class TestTargetProof(unittest.TestCase):
    def fixture(self):
        c=Client();j=db();old=add(j,c,"a","prior",2);new=add(j,c,"a","new",3)
        rows=receipt_rows(j,"a","a",{"a/inbox":"inbox","a/sent":"sent"})
        g=sqlite3.connect(":memory:");gateway_schema(g)
        gateway_add(g,next(x for x in rows if x["receiptId"]==new),"1"*64)
        return c,j,g,rows,[old]
    def prove(self,c,g,rows,prior,verify=None,pin=None):
        g.execute("PRAGMA query_only=ON")
        return attest(g,"a",rows,prior,pin or prior_pin("a",prior),verify or (lambda r:c.live.get(r["receiptId"])==r),lambda:True,time.monotonic()+30)
    def test_current_gateway_and_prior_exact_uid(self):
        c,j,g,rows,prior=self.fixture()
        seen=[]
        def verify(r):seen.append(r["receiptId"]);return c.live[r["receiptId"]]==r
        self.assertEqual(self.prove(c,g,rows,prior,verify),readback_expected("a",rows))
        self.assertEqual(seen,[x["receiptId"] for x in rows])
    def fail(self,edit):
        c,j,g,rows,prior=self.fixture();edit(c,g,rows,prior)
        with self.assertRaises(Denied):self.prove(c,g,rows,prior)
    def test_pending_gateway(self):self.fail(lambda c,g,r,p:g.execute("UPDATE envelope SET state='pending'"))
    def test_wrong_uid(self):self.fail(lambda c,g,r,p:g.execute("UPDATE imap_receipt SET uid='9'"))
    def test_wrong_meta(self):self.fail(lambda c,g,r,p:g.execute("UPDATE envelope SET meta='{}'"))
    def test_orphan(self):self.fail(lambda c,g,r,p:g.execute("INSERT INTO imap_receipt VALUES('a',?,'s','123','9')",("2"*64,)))
    def test_missing_current(self):self.fail(lambda c,g,r,p:g.execute("DELETE FROM envelope"))
    def test_prior_uid_missing(self):self.fail(lambda c,g,r,p:c.live.pop(p[0]))
    def test_prior_pin_mismatch(self):
        c,j,g,rows,prior=self.fixture()
        with self.assertRaises(Denied):self.prove(c,g,rows,prior,pin="0"*64)
    def test_read_only_required(self):
        c,j,g,rows,prior=self.fixture()
        with self.assertRaises(Denied):attest(g,"a",rows,prior,prior_pin("a",prior),lambda _:True,lambda:True,time.monotonic()+30)
if __name__=="__main__":unittest.main()
