import unittest
from copy import deepcopy
from receipt_v2 import key
from pending_uid_proof import reconcile
def e(ref,sha="a"*64,account="a",box="b"):
    return {"accountId":account,"ref":ref*64,"mailboxId":box,"sha256":sha,"size":123,"receivedAt":"2023-11-14T22:13:20Z","keywords":{"$seen":True}}
def l(entry,state,uv=None,u=None):
    return {"entry":entry,"state":state,"destinationId":key(entry["accountId"],entry["mailboxId"],uv,u) if state=="verified" else None,"uidvalidity":uv,"uid":u}
def row(entry,uid,hash_proof=True):
    return {k:v for k,v in entry.items() if k!="ref"}|{"uidvalidity":"10","uid":str(uid),"sha256":entry["sha256"] if hash_proof else None}
def m(count):
    return [{"accountId":"a","mailboxId":"b","uidvalidity":"10","totalEmails":count,"complete":True}]
class PendingProofTests(unittest.TestCase):
    def test_exact_ack_and_unique_unknown(self):
        old=e("0");a=e("1");b=e("2","b"*64);c=e("3","c"*64)
        p=reconcile([a,b,c],[l(old,"verified","10","1"),l(a,"verified","10","2"),l(b,"pending","10","3"),l(c,"pending")],[row(old,1,False),row(a,2),row(b,3),row(c,4)],m(4))
        self.assertEqual(len(p["proofs"]),3)
        self.assertEqual({x["proof"] for x in p["proofs"]},{"durable-ack-verified","durable-ack-pending","exhaustive-unique-multiset"})
        self.assertFalse(p["retryAuthorized"]);self.assertFalse(p["unresolved"])
    def test_partial_identical_group_validation_only(self):
        a,b=e("1"),e("2")
        p=reconcile([a,b],[l(a,"pending"),l(b,"pending")],[row(a,1)],m(1))
        self.assertFalse(p["proofs"]);self.assertEqual(len(p["unresolved"]),2);self.assertFalse(p["retryAuthorized"])
        p=reconcile([a,b],[l(a,"pending"),l(b,"pending")],[row(a,1),row(b,2)],m(2))
        self.assertEqual(len(p["proofs"]),2);self.assertFalse(p["unresolved"])
    def test_no_unknown_uid_is_not_retry_authorization(self):
        a=e("1")
        p=reconcile([a],[l(a,"pending")],[],m(0))
        self.assertEqual(len(p["unresolved"]),1);self.assertFalse(p["retryAuthorized"])
    def test_negative_complete_inventory_and_uidvalidity(self):
        a=e("1");ledger=[l(a,"pending","10","1")];rows=[row(a,1)]
        for inv,manifest in [(rows,m(2)),(rows,[{**m(1)[0],"complete":False}]),([{**rows[0],"uidvalidity":"11"}],m(1)),([{**rows[0],"sha256":"f"*64}],m(1)),([{**rows[0],"sha256":None}],m(1)),([rows[0],rows[0]],m(2))]:
            with self.assertRaises(Exception):reconcile([a],ledger,inv,manifest)
        with self.assertRaises(Exception):reconcile([a],ledger,[],m(0))
    def test_unattributed_unknown_refused(self):
        a=e("1");b=e("2","b"*64)
        with self.assertRaises(Exception):reconcile([a],[l(a,"pending")],[row(b,1)],m(1))
        with self.assertRaises(Exception):reconcile([a],[l(a,"pending")],[row(a,1),row(a,2)],m(2))
if __name__=="__main__":unittest.main()
