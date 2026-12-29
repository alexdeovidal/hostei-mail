import copy
import hashlib
import subprocess
import tempfile
import unittest
from datetime import datetime,timezone,timedelta
from pathlib import Path
from backup_schema2_prototype import CmsSealer,CmsOpener,build_checkpoint,verify_checkpoint,canon,MOTOR_ID,WEB_ID
from test_backup_schema2_prototype import FixtureSnapshot,fixture_contents,FakeStore,checkpoint,due,MODE,INSTALL,IMAGES
from backup_receipt_projector import projection,ProjectionGate,sha

def run(*a,input=None):return subprocess.run(a,input=input,check=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30).stdout
def now():return datetime.now(timezone.utc)

class SignedProjectorTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.cert=self.root/"cert.pem";self.key=self.root/"cms.pem"
        run("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","3","-subj","/CN=FixtureCMS",
            "-keyout",str(self.key),"-out",str(self.cert))
        self.cpriv=self.root/"closure.key";self.rpriv=self.root/"restore.key"
        self.cpub,self.rpub=[self.gen(k) for k in (self.cpriv,self.rpriv)]
        snapshot=FixtureSnapshot(fixture_contents());store=FakeStore(self.root/"objects")
        self.receipt,_=build_checkpoint(installation=INSTALL,checkpoint=checkpoint(),snapshot=snapshot,snapshot_digest=snapshot.digest,
            store=store,sealer=CmsSealer(self.cert),index_path=self.root/"build.sqlite",mode=MODE,horizon=due(31),
            part_size=4096,shard_size=2048,image_ids=IMAGES)
        self.verified=verify_checkpoint(installation=INSTALL,receipt=self.receipt,store=store,opener=CmsOpener(self.cert,self.key),
            index_path=self.root/"verified.sqlite")
        self.tenant="synthetic-tenant"
        self.closure=dict(installation=INSTALL,tenant=self.tenant,receipt_sha256=sha(canon(self.receipt)),
          snapshot_sha256=self.verified["snapshot_sha256"],records=self.verified["records"],status=self.verified["status"],observed=now().isoformat())
    def tearDown(self):self.tmp.cleanup()
    def gen(self,p):
        run("openssl","genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048","-out",str(p))
        return run("openssl","pkey","-in",str(p),"-pubout")
    def sign(self,d,key):return run("openssl","dgst","-sha256","-sign",str(key),input=canon(d))
    def project(self,c=None,sig=None,**kw):
        c=c or self.closure
        return projection(INSTALL,self.tenant,self.receipt,c,sig or self.sign(c,self.cpriv),self.cpub,sha(self.cpub),**kw)
    def test_signed_actual_verified_closure_not_native_restore(self):
        p=self.project()
        self.assertEqual(p["status"],"REMOTE_CLOSURE_VERIFIED_PENDING_NATIVE_RESTORE")
        self.assertEqual(p["restore_status"],"NOT_TESTED")
        self.assertNotIn("root",p);self.assertNotIn("version",p);self.assertNotIn("key",p)
        wrong=copy.deepcopy(self.closure);wrong["tenant"]="other"
        with self.assertRaisesRegex(ProjectionGate,"scope"):self.project(wrong)
        with self.assertRaisesRegex(ProjectionGate,"signature"):self.project(wrong,self.sign(self.closure,self.cpriv))
        with self.assertRaisesRegex(ProjectionGate,"key_pin"):
            projection(INSTALL,self.tenant,self.receipt,self.closure,self.sign(self.closure,self.cpriv),self.cpub,"0"*64)
    def test_native_evidence_separation_and_incomplete_collaboration(self):
        # Synthetic attestation only exercises projector; not a real native
        # restore. The exact runtime fixture does not prove collaboration.
        expected=("fresh_storage","native_chunks","opaque_blobs","mime","folders","flags","dates","smtp_delivery",
                  "post_point_exclusion","collaboration","source_untouched")
        r=dict(installation=INSTALL,tenant=self.tenant,receipt_sha256=sha(canon(self.receipt)),
            snapshot_sha256=self.verified["snapshot_sha256"],status="NATIVE_RESTORE_VERIFIED",observed=now().isoformat(),
            images={"motor":MOTOR_ID,"webmail":WEB_ID},checks={k:True for k in expected})
        bad=copy.deepcopy(r);bad["checks"]["collaboration"]=False
        with self.assertRaisesRegex(ProjectionGate,"incomplete"):
            self.project(restore=bad,restore_signature=self.sign(bad,self.rpriv),restore_pub=self.rpub,restore_pin=sha(self.rpub))
        with self.assertRaisesRegex(ProjectionGate,"independent"):
            self.project(restore=r,restore_signature=self.sign(r,self.cpriv),restore_pub=self.cpub,restore_pin=sha(self.cpub))
        p=self.project(restore=r,restore_signature=self.sign(r,self.rpriv),restore_pub=self.rpub,restore_pin=sha(self.rpub))
        self.assertEqual(p["status"],"FULL_RESTORE_VERIFIED")
        self.assertEqual(p["restore_status"],"VERIFIED")

if __name__=="__main__":unittest.main(verbosity=2)
