import copy
import datetime as dt
import hashlib
import tempfile
import unittest
import uuid
from pathlib import Path
from provisioning_pool_mock import Pool,MockCustodian,GateError,ROLE_CAPS,now

def uid():return uuid.uuid4().hex
def fixture_slot(max_bytes=10**9):
    sid=uid();active="hmail-fixture-active-"+sid[:15];backup="hmail-fixture-backup-"+sid[:15]
    roles={}
    for name,caps in ROLE_CAPS.items():
        roles[name]={"bucket":active if name.startswith("active_") else backup,
                     "prefix":"production/" if name.startswith("active_") else "checkpoints/"+sid+"/",
                     "capabilities":sorted(caps),"secret_ref":"vault://fixture/"+uid(),
                     "key_id_sha256":hashlib.sha256(uid().encode()).hexdigest()}
    return dict(slot=sid,active_bucket=active,backup_bucket=backup,active_prefix="production/",
        backup_prefix="checkpoints/"+sid+"/",roles=roles,max_bytes=max_bytes,private=True,
        encrypted=True,object_lock="COMPLIANCE",lock_days=30,region="us-west-001",
        expiry=(now()+dt.timedelta(days=90)).isoformat(),created=now().isoformat())

def request(n=100):return dict(request=uid(),tenant=uid(),estimated_bytes=n)
def evidence(req,sid,stage,checks):return dict(request=req["request"],slot=sid,stage=stage,
    observed=now().isoformat(),artifact=hashlib.sha256(uid().encode()).hexdigest(),checks={k:True for k in checks})

class PoolTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.path=Path(self.tmp.name)/"pool.db";self.c=MockCustodian(b"x"*32);self.p=Pool(self.path,self.c)
    def tearDown(self):
        self.p.close();self.tmp.cleanup()
    def add(self,s):self.p.add_attested_slot(s,self.c.sign(s))
    def apply(self,e):return self.p.apply_evidence(e,self.c.sign(e))
    def test_launch_is_idempotent_and_no_slot_reuse(self):
        a,b=fixture_slot(),fixture_slot();self.add(a);self.add(a);self.add(b)
        x,y,z=request(),request(),request()
        first=self.p.reserve(x);self.assertEqual(first,self.p.reserve(x))
        second=self.p.reserve(y);self.assertNotEqual(first["slot"],second["slot"])
        with self.assertRaisesRegex(GateError,"pool_exhausted"):self.p.reserve(z)
        altered={**x,"estimated_bytes":101}
        with self.assertRaisesRegex(GateError,"idempotency"):self.p.reserve(altered)
        same_tenant={**x,"request":uid()}
        with self.assertRaisesRegex(GateError,"tenant_already"):self.p.reserve(same_tenant)
        self.assertTrue(self.p.report()["replenish_before_exhausted"])
        self.p.close();self.p=Pool(self.path,self.c)
        self.assertEqual(self.p.reserve(x),first);self.assertEqual(self.p.report()["eligible_free"],0)
    def test_bad_capabilities_and_prefix_rejected(self):
        for changed in ("deleteFiles","writeKeys","bypassGovernance","writeBucketRetentions"):
            s=fixture_slot();s["roles"]["backup_writer"]["capabilities"].append(changed)
            with self.assertRaisesRegex(GateError,"least_privilege"):self.add(s)
        s=fixture_slot();s["roles"]["backup_writer"]["prefix"]=""
        with self.assertRaisesRegex(GateError,"role_exact_scope"):self.add(s)
        s=fixture_slot();s["private"]=False
        with self.assertRaisesRegex(GateError,"private"):self.add(s)
        s=fixture_slot();s["expiry"]=(now()+dt.timedelta(days=5)).isoformat()
        with self.assertRaisesRegex(GateError,"expiry"):self.add(s)
        s=fixture_slot();s["lock_days"]=1
        with self.assertRaisesRegex(GateError,"lock"):self.add(s)
    def test_cross_slot_buckets_and_keys_rejected(self):
        s=fixture_slot();self.add(s)
        t=fixture_slot();t["active_bucket"]=s["backup_bucket"]
        for n in ("active_runtime","active_backup_reader"):t["roles"][n]["bucket"]=t["active_bucket"]
        with self.assertRaisesRegex(GateError,"cross_slot_bucket"):self.add(t)
        t=fixture_slot();t["roles"]["backup_writer"]["secret_ref"]=s["roles"]["backup_writer"]["secret_ref"]
        with self.assertRaisesRegex(GateError,"cross_slot_role"):self.add(t)
        self.assertEqual(self.p.report()["eligible_free"],1)
    def test_quota_HOLD_and_forged_evidence(self):
        s=fixture_slot(500);self.add(s)
        with self.assertRaisesRegex(GateError,"capacity"):self.p.reserve(request(501))
        r=request(500);sid=self.p.reserve(r)["slot"]
        e=evidence(r,sid,"STAGED",("scope_reproved","encryption","quota","unique_runtime","source_preserved"))
        with self.assertRaisesRegex(GateError,"signature"):self.p.apply_evidence(e,"0"*64)
        self.p.hold(r["request"])
        with self.assertRaisesRegex(GateError,"out_of_order"):self.apply(e)
        with self.assertRaisesRegex(GateError,"pool_exhausted"):self.p.reserve(request())
        self.assertEqual(self.p.report()["stages"],{"HOLD":1})
    def test_restore_and_delta_are_gate_not_cutover(self):
        s=fixture_slot();self.add(s);r=request();sid=self.p.reserve(r)["slot"]
        staged=evidence(r,sid,"STAGED",("scope_reproved","encryption","quota","unique_runtime","source_preserved"))
        migrated=evidence(r,sid,"MIGRATED",("source_preserved","mime","folders","accounts","collaboration","delta"))
        restore=evidence(r,sid,"RESTORE_VERIFIED",("native_restore","closure","retention","source_preserved"))
        ready=evidence(r,sid,"CUTOVER_READY",("fresh_delta","smtp_send_receive","mx_plan","rollback","source_preserved"))
        with self.assertRaisesRegex(GateError,"out_of_order"):self.apply(ready)
        incorrect=copy.deepcopy(staged);incorrect["slot"]=uid()
        with self.assertRaisesRegex(GateError,"cross_tenant"):self.apply(incorrect)
        self.assertEqual(self.apply(staged),"STAGED");self.assertEqual(self.apply(staged),"STAGED")
        bad=copy.deepcopy(migrated);bad["checks"]["collaboration"]=False
        with self.assertRaisesRegex(GateError,"missing_required"):self.apply(bad)
        self.assertEqual(self.apply(migrated),"MIGRATED")
        self.assertEqual(self.apply(restore),"RESTORE_VERIFIED")
        self.assertEqual(self.apply(ready),"CUTOVER_READY")
        self.assertEqual(self.p.report()["stages"],{"CUTOVER_READY":1})
        self.assertNotIn("ACTIVE",self.p.report()["stages"])

if __name__=="__main__":unittest.main(verbosity=2)
