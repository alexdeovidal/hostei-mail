import copy,hashlib,json,os,sqlite3,time,unittest
from unittest.mock import patch
from native_baseline_lab import *
from native_root_lane_lab import NativeRootLane
from window_root_adapter import RootLane
from window_job import check_counts
from indexed_jmap_runner import schema as receipt_schema
from receipt_v2 import schema as uid_schema
from source_stream_contract import Denied
from dual_window_scheduler import run,POLICY
from scoped_https_gateway import validate_jmap,READ

class Client:
    def __init__(self,aid="a"):
        self.aid=aid;self.ids={"inbox":["native-1"],"sent":[]};self.revision=1
        self.calls=[];self.live={};self.proofs=0;self.after_proof=None;self.query_hook=None
    def touch(self):self.revision+=1
    def call(self,method,args):
        # Exercise actual V4 allowlist with every exact request.
        req={"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],"methodCalls":[[method,{"accountId":self.aid,**args},"c"]]}
        validate_jmap(json.dumps(req).encode(),{self.aid})
        self.calls.append(method)
        if method=="Mailbox/get":
            return {"accountId":self.aid,"state":str(self.revision),"list":[{"id":k,"totalEmails":len(v)} for k,v in self.ids.items()],"notFound":[]}
        assert method=="Email/query"
        mb=args["filter"]["inMailbox"];pos=args["position"];limit=args["limit"]
        r={"accountId":self.aid,"queryState":str(self.revision),"position":pos,"total":len(self.ids[mb]),"ids":self.ids[mb][pos:pos+limit]}
        if self.query_hook:self.query_hook(r,mb,pos)
        return r
    def proof(self,rows):
        self.proofs+=1
        valid=all(self.live.get(x["receiptId"])==x for x in rows)
        r=readback_expected(self.aid,rows)
        if not valid:r["missing"]=1
        if self.after_proof:self.after_proof()
        return r
def db():
    j=sqlite3.connect(":memory:");receipt_schema(j);uid_schema(j);return j
def spec(client,native=None):
    native=client.ids if native is None else native
    return {"schema":1,"targetAccount":client.aid,"folders":[{"mailboxId":k,"ids":sorted(v)} for k,v in sorted(native.items())],"evidenceSha256":"f"*64}
def add(j,c,account,source_key,uid,mb="inbox",missing=False):
    logical=account+"/"+mb;uid=str(uid);uv="123"
    rid=v2_key(c.aid,mb,uv,uid);n=8;ns=1700000000000000000;sha=hashlib.sha256(source_key.encode()).hexdigest();kw={}
    with j:
        j.execute("INSERT INTO receipts VALUES(?,?,?,?,?,?,?,?,?)",(account,logical,source_key,rid,n,ns,sha,json.dumps(kw),"verified"))
        j.execute("INSERT INTO uid_receipts_v2 VALUES(?,?,?,?,?,?,?,?)",(account,logical,source_key,c.aid,mb,uv,uid,rid))
    row={"targetAccount":c.aid,"mailboxId":mb,"uidvalidity":uv,"uid":uid,"receiptId":rid,"size":n,"sha256":sha,"receivedAt":stamp(ns),"keywords":kw}
    if not missing:c.live[rid]=row
    c.ids[mb].append("generated-"+uid);c.touch()
    return rid
def gate(c,j,account="a",native=None):
    s=spec(c,native)
    return FrozenNativeBaseline(c,j,account,{account+"/inbox":"inbox",account+"/sent":"sent"},s,digest(s),c.proof,lambda:True,time.monotonic()+120)
def check(c,j,g,account="a"):
    return check_counts(c,j,account,{account+"/inbox":"inbox",account+"/sent":"sent"},g,c.proof)

class TestBaseline(unittest.TestCase):
    def test_native_plus_migration(self):
        c=Client();j=db()
        with self.assertRaises(Denied):check_counts(c,j,"a",{"a/inbox":"inbox","a/sent":"sent"})
        g=gate(c,j);add(j,c,"a","new1",2)
        self.assertEqual(check(c,j,g),{"verified":1,"native":1})
        add(j,c,"a","new2",3,"sent");self.assertEqual(check(c,j,g),{"verified":2,"native":1})
        self.assertEqual(set(c.calls),READ)
        self.assertEqual(j.execute("SELECT count(*) FROM receipts").fetchone()[0],2)
    def test_prior_receipt_native_partition(self):
        c=Client();j=db();add(j,c,"a","old",9)
        g=gate(c,j,native={"inbox":["native-1"],"sent":[]})
        self.assertEqual(check(c,j,g),{"verified":1,"native":1})
        bad=spec(c,{"inbox":[],"sent":[]})
        with self.assertRaises(Denied):FrozenNativeBaseline(c,j,"a",{"a/inbox":"inbox","a/sent":"sent"},bad,digest(bad),c.proof,lambda:True,time.monotonic()+120)
    def test_dynamic_extra_sticky(self):
        c=Client();j=db();g=gate(c,j)
        c.ids["inbox"].append("arrival");c.touch()
        with self.assertRaises(Denied):check(c,j,g)
        self.assertTrue(g.stopped);c.ids["inbox"].remove("arrival");c.touch()
        with self.assertRaises(Denied):check(c,j,g)
    def test_native_replacement_same_count(self):
        c=Client();j=db();g=gate(c,j);c.ids["inbox"]=["different"];c.touch()
        with self.assertRaises(Denied):check(c,j,g)
    def test_masked_missing_uid(self):
        c=Client();j=db();g=gate(c,j)
        # Missing imported message + newly delivered native looks like exact
        # one-ID delta by counts. Independent local UID proof must fail.
        add(j,c,"a","new",2,missing=True);c.ids["inbox"][-1]="native-arrival";c.touch()
        with self.assertRaises(Denied):check(c,j,g)
        self.assertTrue(g.stopped)
    def test_concurrent_after_readback(self):
        c=Client();j=db();g=gate(c,j);add(j,c,"a","new",2)
        def mutate():c.ids["inbox"].append("arrival");c.touch()
        c.after_proof=mutate
        with self.assertRaises(Denied):check(c,j,g)
    def test_pagination_and_query_drift(self):
        c=Client();j=db();c.ids["inbox"]=["native-%04d"%i for i in range(PAGE+3)]
        g=gate(c,j);self.assertEqual(check(c,j,g)["native"],PAGE+3)
        def mutate(r,mb,pos):
            if pos:r["queryState"]="changed"
        c.query_hook=mutate
        with self.assertRaises(Denied):check(c,j,g)
    def test_duplicate_page(self):
        c=Client();j=db();c.ids["inbox"]=["native-%04d"%i for i in range(PAGE+2)]
        def dup(r,mb,pos):
            if mb=="inbox" and pos:r["ids"][0]="native-0000"
        c.query_hook=dup
        with self.assertRaises(Denied):gate(c,j)
    def test_pending_and_legacy(self):
        c=Client();j=db()
        j.execute("INSERT INTO receipts VALUES(?,?,?,?,?,?,?,?,?)",("a","a/inbox","pending",None,8,1,"f"*64,"{}","pending"))
        with self.assertRaises(Denied):gate(c,j)
        j.execute("UPDATE receipts SET state='verified',destination_id='legacy'")
        with self.assertRaises(Denied):gate(c,j)
    def test_wrong_pin_account(self):
        c=Client();j=db();s=spec(c)
        with self.assertRaises(Denied):FrozenNativeBaseline(c,j,"a",{"a/inbox":"inbox"},s,"0"*64,c.proof,lambda:True,time.monotonic()+120)
        g=gate(c,j);c.aid="other"
        with self.assertRaises(Denied):check(c,j,g)

class Source:
    def __init__(self,a):
        self.db=sqlite3.connect(":memory:")
        self.db.execute("CREATE TABLE source_index(relative_path,logical_folder,message_key,storage_state,size_bytes,mtime_ns,inode,device)")
        self.db.execute("INSERT INTO source_index VALUES(?,?,?,?,?,?,?,?)",(a+"/inbox/cur/one:2,",a+"/inbox","one","cur",8,1700000000000000000,1,1))
    def row(self,rid):return self.db.execute("SELECT * FROM source_index WHERE rowid=?",(rid,)).fetchone()

class TestRootLaneIntegration(unittest.TestCase):
    def test_exact_scheduler_native_wrapper(self):
        clients={a:Client(a) for a in ("a","b")};lanes=[]
        def fake_init(self,c,lane,client_class=None):
            self.c=c;self.l=lane;self.account=lane["account"];self.cursor=0
            self.src=Source(self.account);self.j=db();self.client=clients[self.account];self.ref=b"x"*32
            self.lock=os.open("/dev/null",os.O_RDONLY)
            from envelope_receiver import schema as gateway_schema
            self.client.gateway=sqlite3.connect(":memory:");gateway_schema(self.client.gateway)
            self.client.gateway.execute("PRAGMA query_only=ON")
        def fake_send(j,source,ids,client,boxes,custom,ref,protocol_version):
            self.assertEqual(protocol_version,2);self.assertEqual(len(ids),1)
            account=source.row(ids[0])[0].split("/")[0]
            rid=add(j,client,account,"one",2)
            row=client.live[rid];ref_id="1"*64
            meta={"ref":ref_id,**{k:row[k] for k in ("sha256","size","mailboxId","keywords","receivedAt")}}
            client.gateway.execute("PRAGMA query_only=OFF") # synthetic fixture producer only
            client.gateway.execute("INSERT INTO envelope VALUES(?,?,?,?,?)",(client.aid,ref_id,canonical(meta).decode("ascii"),rid,"verified"))
            client.gateway.execute("INSERT INTO imap_receipt VALUES(?,?,?,?,?)",(client.aid,ref_id,"before",row["uidvalidity"],row["uid"]))
            client.gateway.commit();client.gateway.execute("PRAGMA query_only=ON")
            return 1,8
        def factory(a):
            c=clients[a];s=spec(c)
            from target_uid_readback_lab import attest,prior_pin
            def target_proof(rows):
                c.proofs+=1
                return attest(c.gateway,c.aid,rows,[],prior_pin(c.aid,[]),lambda r:c.live.get(r["receiptId"])==r,lambda:True,time.monotonic()+120)
            lane=NativeRootLane({"workUntil":time.time()+1000},{"account":a,"accountId":a,"boxes":{a+"/inbox":"inbox",a+"/sent":"sent"},"custom":{}},s,digest(s),target_proof,lambda:True,time.monotonic()+120)
            lanes.append(lane);return lane
        with patch.object(RootLane,"__init__",fake_init),patch("window_root_adapter.send_new",side_effect=fake_send):
            result=run([lambda:factory("a"),lambda:factory("b")],policy={**POLICY,"max_messages":2,"max_bytes":16},cleanup=lambda _:True)
        self.assertEqual((result["status"],result["verified"],result["bytes"],result["errors"]),("WINDOW_LIMIT",2,16,0))
        self.assertTrue(all(c.proofs>=4 and set(c.calls)==READ for c in clients.values()))
        self.assertEqual(len(lanes),2)
        print("PASS exact RootLane + scheduler native preflight/pre-send/post-send/check/final readback, two verified")
if __name__=="__main__":unittest.main()
