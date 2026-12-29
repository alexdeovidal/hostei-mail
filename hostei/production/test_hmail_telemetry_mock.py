import copy
import hashlib
import tempfile
import unittest
import uuid
from pathlib import Path
from datetime import timedelta
from hmail_telemetry_mock import Binding,ReadOnlyCollectors,TelemetryStore,TelemetryGate,sign_fixture,now

def uid():return uuid.uuid4().hex
def sha(v):return hashlib.sha256(v.encode()).hexdigest()
def fixture_bindings(tenant=None,vps=None):
    tenant=tenant or uid();vps=vps or uid();inst=uid()
    return [Binding(uid(),inst,tenant,k,hashlib.sha256(uid().encode()).digest(),vps)
            for k in ("stalwart","storage","backup","vps")]

class ProviderFixture:
    def __init__(self,b):self.b=b;self.called=[]
    def _scope(self,i,t,v):
        assert (i,t,v)==(self.b.installation,self.b.tenant,self.b.vps);self.called.append(self.b.kind)
    def mail_counters(self,i,t,v):
        self._scope(i,t,v);return dict(accounts=24,domains=1,quota_bytes=1000000,used_bytes=200000,
          queue_depth=3,submitted_5m=21,rejected_5m=2,spam_detected_5m=1,auth_failures_5m=4,
          spf="OK",dkim="OK",dmarc="PENDENTE",feature_source="FIXTURE_AGGREGATE")
    def storage_counters(self,i,t,v):
        self._scope(i,t,v);return dict(current_objects=35,current_bytes=14805027,version_count=35,version_bytes=14805027,
            delete_markers=0,prefix_proved=True,provider="FIXTURE_B2",storage_identity_attested=True)
    def backup_receipt_projection(self,i,t,v):
        self._scope(i,t,v);t=now()-timedelta(hours=1)
        return dict(status="REMOTE_CLOSURE_VERIFIED_PENDING_NATIVE_RESTORE",receipt_sha256=sha("fixture"),
           checkpoint_utc=t.isoformat(),retention_until_utc=(t+timedelta(days=30)).isoformat(),
           restore_status="NOT_TESTED",restore_evidence_sha256=None,restore_utc=None)
    def health_counters(self,i,t,v):
        self._scope(i,t,v);return dict(vps=v,cpu_pct=27,memory_pct=51,disk_free_bytes=60*10**9,
                                   smtp_ready=True,jmap_ready=True,assignment="COMPARTILHADA")

def fixture_sample(b,seq=1,observed=None):return ReadOnlyCollectors(b,ProviderFixture(b)).collect(seq,observed)

class TelemetryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.a=fixture_bindings()
        self.b=fixture_bindings(vps=self.a[0].vps) # shared host still distinct tenant identity
        self.path=Path(self.tmp.name)/"telemetry.db";self.s=TelemetryStore(self.path,self.a+self.b)
    def tearDown(self):self.s.close();self.tmp.cleanup()
    def test_scope_redacted_and_replay(self):
        d,sig=fixture_sample(self.a[0]);self.assertEqual(self.s.ingest(d,sig),"INGESTED")
        self.assertEqual(self.s.ingest(d,sig),"DUPLICATE")
        forged=copy.deepcopy(d);forged["tenant"]=self.b[0].tenant
        with self.assertRaisesRegex(TelemetryGate,"scope"):self.s.ingest(forged,sign_fixture(self.a[0],forged))
        with self.assertRaisesRegex(TelemetryGate,"signature"):self.s.ingest(d,"0"*64)
        conflicting=copy.deepcopy(d);conflicting["payload"]["accounts"]=1000
        with self.assertRaisesRegex(TelemetryGate,"sequence_conflict"):self.s.ingest(conflicting,sign_fixture(self.a[0],conflicting))
        body=copy.deepcopy(d);body["payload"]["subject"]="not allowed"
        with self.assertRaisesRegex(TelemetryGate,"unexpected_fields"):self.s.ingest(body,sign_fixture(self.a[0],body))
        other,_=fixture_sample(self.b[0])
        with self.assertRaisesRegex(TelemetryGate,"signature"):self.s.ingest(other,sig)
        self.s.close();self.s=TelemetryStore(self.path,self.a+self.b)
        self.assertEqual(self.s.ingest(d,sig),"DUPLICATE")
    def test_freshness_no_data_and_unknown_no_zero(self):
        x=self.s.read_model("master")
        self.assertEqual(x[self.a[0].tenant]["signals"]["storage"]["state"],"SEM_DADOS")
        d,sig=fixture_sample(self.a[0])
        self.s.ingest(d,sig)
        stale=self.s.read_model("master",when=now()+timedelta(minutes=6))
        self.assertEqual(stale[self.a[0].tenant]["signals"]["stalwart"]["state"],"DESATUALIZADO")
        self.assertIsNone(stale[self.a[0].tenant]["signals"]["stalwart"]["data"])
        old,sig=fixture_sample(self.a[0],2,now()-timedelta(hours=1))
        with self.assertRaisesRegex(TelemetryGate,"not_fresh"):self.s.ingest(old,sig)
        future,sig=fixture_sample(self.a[0],2,now()+timedelta(minutes=5))
        with self.assertRaisesRegex(TelemetryGate,"not_fresh"):self.s.ingest(future,sig)
        newer,sig=fixture_sample(self.a[0],2);self.s.ingest(newer,sig)
        with self.assertRaisesRegex(TelemetryGate,"replay"):self.s.ingest(d,sign_fixture(self.a[0],d))
    def test_client_scope_and_shared_vps_no_leak(self):
        for b in self.a+self.b:
            self.s.ingest(*fixture_sample(b))
        allowed=self.s.read_model("cliente",{self.a[0].tenant})
        self.assertEqual(set(allowed),{self.a[0].tenant})
        self.assertEqual(set(allowed[self.a[0].tenant]["signals"]),{"stalwart","storage"})
        with self.assertRaisesRegex(TelemetryGate,"tenant_session"):self.s.read_model("cliente",{self.a[0].tenant,self.b[0].tenant})
        admin=self.s.read_model("master")
        self.assertEqual(len(admin),2)
        wrong=copy.deepcopy(fixture_sample(self.a[3],2)[0]);wrong["payload"]["vps"]=uid()
        with self.assertRaisesRegex(TelemetryGate,"assignment"):self.s.ingest(wrong,sign_fixture(self.a[3],wrong))
    def test_backup_closure_not_restore_and_retention(self):
        b=self.a[2];d,sig=fixture_sample(b);self.s.ingest(d,sig)
        p=self.s.read_model("master")[b.tenant]["signals"]["backup"]["data"];self.assertEqual(p["display_state"],"INTEGRIDADE_VERIFICADA_RESTORE_PENDENTE")
        full=copy.deepcopy(d);full["seq"]=2;full["payload"]["status"]="FULL_RESTORE_VERIFIED"
        with self.assertRaisesRegex(TelemetryGate,"full_restore"):self.s.ingest(full,sign_fixture(b,full))
        full["payload"].update(restore_status="VERIFIED",restore_evidence_sha256=sha("restore"),restore_utc=now().isoformat())
        self.s.ingest(full,sign_fixture(b,full))
        self.assertEqual(self.s.read_model("master")[b.tenant]["signals"]["backup"]["data"]["display_state"],"RESTORE_VERIFICADO")
        old=copy.deepcopy(full);old["seq"]=3;old["payload"]["checkpoint_utc"]=(now()-timedelta(days=2)).isoformat()
        self.s.ingest(old,sign_fixture(b,old))
        self.assertEqual(self.s.read_model("master")[b.tenant]["signals"]["backup"]["data"]["display_state"],"CHECKPOINT_ATRASADO")
    def test_storage_scope_and_exact_method(self):
        b=self.a[1];p=ProviderFixture(b);x=ReadOnlyCollectors(b,p);d,sig=x.collect(1)
        self.assertEqual(p.called,["storage"]);self.s.ingest(d,sig)
        bad=copy.deepcopy(d);bad["payload"]["prefix_proved"]=False
        with self.assertRaisesRegex(TelemetryGate,"unproved"):self.s.ingest(bad,sign_fixture(b,bad))
        self.assertEqual(self.s.read_model("master")[b.tenant]["signals"]["storage"]["data"]["current_objects"],35)

if __name__=="__main__":unittest.main(verbosity=2)
