import unittest
from folder_fidelity_plan import decode_component,plan,verify_readback,Rejected
from local_imap_append import modified_utf7

def n(path,role=None,sub=True,structural=False):
    return {"path":path,"role":role,"subscribed":sub,"structural":structural}
def d(id,name,role,total=0,sub=True):
    return {"id":id,"name":name,"role":role,"totalEmails":total,"isSubscribed":sub}
DEFAULTS=[d("i","Inbox","inbox"),d("s","Sent Items","sent"),d("j","Junk Mail","junk"),d("t","Deleted Items","trash"),d("dr","Drafts","drafts")]
class FolderFidelity(unittest.TestCase):
    def test_encoding(self):
        value="Revisão & férias"
        self.assertEqual(decode_component(modified_utf7(value),"imap-modified-utf7"),value)
        self.assertEqual(decode_component(value,"utf8"),value)
        for raw,encoding in [(value,"imap-modified-utf7"),("A&B","imap-modified-utf7"),("A/B","utf8"),("","utf8"),("OK","unknown"),("..","utf8")]:
            with self.assertRaises(Rejected):decode_component(raw,encoding)
    def test_native_role_collision_preserve_names_proposal(self):
        rows=[n(["INBOX"],"inbox",False),n(["Sent"],"sent"),n(["Sent Items"])]
        r=plan(rows,"utf8",DEFAULTS)
        self.assertEqual(r["status"],"blockedCollision")
        self.assertEqual(len(r["collisions"]),1)
        self.assertEqual(len(r["collisions"][0]),2)
        p=plan(rows,"utf8",DEFAULTS,mode="preserve-name")
        self.assertEqual(p["status"],"needsExplicitEmptyDefaultRenameApproval")
        self.assertEqual(p["renameProposals"],[{"id":"s","from":"Sent Items","to":"Sent","requiresExplicitApproval":True}])
        self.assertFalse(p["collisions"])
        with self.assertRaises(Rejected):verify_readback(p,[])
        with self.assertRaises(Rejected):plan(rows,"utf8",[d("i","Inbox","inbox"),d("s","Sent Items","sent",total=1)],mode="preserve-name")
    def test_source_case_collision_blocks_both(self):
        rows=[n(["INBOX"],"inbox"),n(["Orders"]),n(["orders"])]
        for mode in ("native-role","preserve-name"):
            self.assertEqual(plan(rows,"utf8",DEFAULTS,mode)["status"],"blockedCollision")
    def test_collision_with_extra_default(self):
        rows=[n(["INBOX"],"inbox"),n(["Drafts"])]
        self.assertEqual(plan(rows,"utf8",DEFAULTS)["status"],"blockedCollision")
    def test_explicit_parent_and_subscription(self):
        rows=[n(["INBOX"],"inbox",False),n(["Dept"],sub=False,structural=True),n(["Dept","Reports"])]
        p=plan(rows,"utf8",DEFAULTS[:1])
        self.assertEqual(p["status"],"readyDryRun")
        self.assertTrue(next(x for x in p["mapping"] if x["role"]=="inbox")["subscribed"])
        with self.assertRaises(Rejected):plan([rows[0],rows[2]],"utf8",DEFAULTS)
        actual=[{"path":list(x["targetPath"]),"role":x["role"],"id":x["existingId"] or "new"+str(i),"isSubscribed":x["subscribed"],"totalEmails":0} for i,x in enumerate(p["mapping"])]
        result=verify_readback(p,actual)
        self.assertTrue(result["completeFolderFidelity"])
        with self.assertRaises(Rejected):verify_readback(plan(rows,"utf8",DEFAULTS),actual)
        extra={"path":["Unmapped"],"role":None,"id":"extra","isSubscribed":True,"totalEmails":0}
        r=verify_readback(p,actual+[extra]);self.assertEqual((r["extraEmpty"],r["extraSubscribed"],r["completeFolderFidelity"]),(1,1,False))
        with self.assertRaises(Rejected):verify_readback(p,actual+[{**extra,"totalEmails":1}])
        tampered=[{**x,"isSubscribed":not x["isSubscribed"]} if i==0 else x for i,x in enumerate(actual)]
        with self.assertRaises(Rejected):verify_readback(p,tampered)
    def test_special_use_spam_from_source_not_guess(self):
        p=plan([n(["INBOX"],"inbox",False),n(["Spam"],"junk",True)],"utf8",DEFAULTS)
        junk=next(x for x in p["mapping"] if x["role"]=="junk")
        self.assertEqual(junk["sourcePath"],("Spam",))
        self.assertEqual(junk["targetPath"],("Junk Mail",))
        self.assertEqual(junk["existingId"],"j")

if __name__=="__main__":unittest.main()
