import unittest,copy,json,tempfile,pathlib
from autonomous_target_cleanup import validate,revoke,verify,digest_expr
from autonomous_target_local_candidate import LocalOps
class Ops:
    def __init__(self,p):
        self.p=p;self.g={"id":p["gatewayId"],"image":p["gatewayImage"],"window":p["windowId"]};self.n={"id":p["networkId"],"window":p["windowId"],"members":[p["gatewayId"],p["motorId"]]};self.rule={"handle":23,"comment":p["rules"][0]["comment"],"expr":[{"accept":None}]};self.keys={(k["accountId"],k["keyId"]) for k in p["keys"]};self.motor=True;self.port=1;self.actions=[]
    def gateway(self,g):return self.g
    def network(self,n):return self.n
    def rules(self,*args):return [self.rule] if self.rule else []
    def remove_gateway(self,g):self.actions.append(("gateway",g));self.g=None;self.port=0;self.n["members"].remove(g)
    def remove_rule(self,*args):self.actions.append(("rule",args));self.rule=None
    def disconnect(self,n,m):self.actions.append(("disconnect",n,m));self.n["members"].remove(m)
    def remove_network(self,n):self.actions.append(("network",n));self.n=None
    def listener_count(self,port):return self.port
    def motor_running(self,g):return self.motor
    def key_present(self,a,k):return (a,k) in self.keys
    def destroy_key(self,a,k):self.actions.append(("key",a,k));self.keys.remove((a,k))
    def receipt_counts(self):return 1,1

class TestCleanup(unittest.TestCase):
    def make(self):
        w="fixture-window-012345";return {"windowId":w,"manifestHash":"f"*64,"maxMessages":2,"gatewayId":"a"*64,"gatewayImage":"sha256:"+"b"*64,"networkId":"c"*64,"motorId":"d"*64,"rules":[{"family":"inet","table":"hostei_guard","chain":"forward","handle":23,"comment":"hostei-migration-"+w,"exprSha256":digest_expr([{"accept":None}])}],"port":2443,"keys":[{"accountId":"A","keyId":"kA"},{"accountId":"B","keyId":"kB"}]}
    def test_nft_counter_runtime_only(self):
        self.assertEqual(digest_expr([{'counter':{'packets':0,'bytes':0}},{'accept':None}]),digest_expr([{'counter':{'packets':23,'bytes':800}},{'accept':None}]))
        self.assertNotEqual(digest_expr([{'counter':{'packets':0,'bytes':0}},{'accept':None}]),digest_expr([{'counter':{'packets':23,'bytes':800}},{'drop':None}]))
    def test_key_id_account_local(self):
        p=self.make();p['keys']=[{'accountId':'A','keyId':'same'},{'accountId':'B','keyId':'same'}];o=Ops(p);self.assertTrue(revoke(p,o));self.assertEqual([x for x in o.actions if x[0]=='key'],[('key','A','same'),('key','B','same')]);self.assertTrue(verify(p,o)['keys_revoked'])
    def test_exact_revoke_and_independent_repeat(self):
        p=self.make();o=Ops(p);self.assertTrue(revoke(p,o));e=verify(p,o);self.assertEqual(e["pending"],1);self.assertEqual(e["verified"],1)
        self.assertEqual([x[0] for x in o.actions],["gateway","rule","disconnect","network","key","key"]);n=len(o.actions);self.assertTrue(revoke(p,o));self.assertEqual(len(o.actions),n);self.assertEqual(verify(p,o),e)
    def test_foreign_resource_or_rule_never_removed(self):
        p=self.make();o=Ops(p);o.rule["expr"]=[{"drop":None}];o.n["members"].append("f"*64)
        self.assertFalse(revoke(p,o));self.assertFalse(o.keys);self.assertEqual([x[0] for x in o.actions],["gateway","key","key"])
        with self.assertRaises(Exception):verify(p,o)
        p=self.make();o=Ops(p);o.g["window"]="foreign";self.assertFalse(revoke(p,o));self.assertTrue(o.g)
        self.assertFalse(any(x[0]=="gateway" for x in o.actions));self.assertFalse(o.keys)
    def test_motor_or_listener_or_key_readback_fail(self):
        p=self.make()
        for field,val in (("motor",False),("port",1),("keys",{("A","kA")})):
            o=Ops(p);self.assertTrue(revoke(p,o));setattr(o,field,val)
            with self.assertRaises(Exception):verify(p,o)
    def test_local_commands_exact_and_key_no_broad_query(self):
        p=self.make();cmd=[];api=[]
        def fake(args):
            cmd.append(args);x=args[-1]
            if args[1]=="ps":return p["gatewayId"]+"\n"
            if args[1:3]==["container","inspect"]:return "|".join(map(json.dumps,[p["gatewayId"],p["gatewayImage"],p["windowId"]]))
            raise AssertionError("unplanned command")
        def call(method,args):
            api.append((method,args))
            if method=="x:ApiKey/get":return {"accountId":args["accountId"],"list":[{"id":args["ids"][0]}],"notFound":[]}
            return {"accountId":args["accountId"],"destroyed":args["destroy"]}
        with tempfile.TemporaryDirectory() as d:
            c={"adminFile":d+"/auth","adminUsername":"admin@example.invalid","receiptFile":d+"/ledger","adminPort":18080};o=LocalOps(p,c,execute=fake,call=call)
            self.assertEqual(o.gateway(p["gatewayId"])["window"],p["windowId"])
            self.assertTrue(o.key_present("A","kA"));o.destroy_key("A","kA")
            self.assertEqual(api,[("x:ApiKey/get",{"accountId":"A","ids":["kA"],"properties":["id"]}),("x:ApiKey/set",{"accountId":"A","destroy":["kA"]})])
            with self.assertRaises(Exception):o.destroy_key("A","foreign")
            with self.assertRaises(Exception):o.remove_gateway(p["motorId"])
            self.assertEqual(len(api),2)
if __name__=="__main__":unittest.main()
