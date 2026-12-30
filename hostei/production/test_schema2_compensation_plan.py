"""Synthetic lab only: capacity holds and real CMS + authenticated resume fixture."""
from datetime import datetime,timezone,timedelta
import os
import time
import unittest

from backup_schema2_prototype import Item,GateError,MAX_SHARD
from schema2_compensation_plan import plan
from schema2_capacity import GIB
import test_backup_schema2_prototype as f
from test_schema2_resume_journal import ResumeFixture

class PlanTest(unittest.TestCase):
    def entries(self):
        for k in ("native_manifest","native_chunk","backup_key","blob_key","config_capsule"):
            yield Item(k,"native/"+k,"synthetic-v1",4096)
        for i in range(5500):
            yield Item("blob","production/synthetic-%05d"%i,"v1",90000)
    def run_plan(self,**kw):
        t=datetime(2030,1,2,8,tzinfo=timezone.utc)
        opts=dict(now=t,due=t+timedelta(minutes=5),recurring_hour=3,recurring_minute=0,
                  free_bytes=186*GIB,bytes_per_second=20*1024**2,requests_per_second=50,
                  max_extra_bytes=2*GIB,max_extra_usd=1.0,storage_usd_per_gb_month=.00695,
                  egress_usd_per_gb=.01,measured_lab=False)
        opts.update(kw)
        return plan(self.entries(),**opts)
    def test_realistic_count_hold(self):
        p=self.run_plan()
        self.assertEqual(p["state"],"HOLD")
        self.assertEqual(p["plan"]["counts"]["blob"],5500)
        self.assertEqual(p["cap_seconds"],600)
        self.assertEqual(p["available_copy_seconds"],420)
        self.assertIn("time_window_estimate",p["holds"])
        self.assertIn("measured_lab_capacity_missing",p["holds"])
        print("SYNTHETIC 5500 request estimate",p["plan"]["request_estimate"],
              "copy estimate sec",p["plan"]["elapsed_serial_seconds"])
    def test_late_and_overlap_hold(self):
        p=self.run_plan(due=datetime(2030,1,2,7,tzinfo=timezone.utc))
        self.assertIn("stale_or_late_window",p["holds"])
        p=self.run_plan(now=datetime(2030,1,2,2,50,tzinfo=timezone.utc),
                        due=datetime(2030,1,2,3,1,tzinfo=timezone.utc))
        self.assertIn("overlap_recurring_window",p["holds"])
    def test_budget_and_disk_hold(self):
        p=self.run_plan(max_extra_bytes=1,max_extra_usd=0,free_bytes=20*GIB)
        self.assertIn("extra_storage_cap",p["holds"])
        self.assertIn("extra_cost_cap",p["holds"])
        self.assertIn("scratch_reserve",p["holds"])
    def test_fast_hypothesis_still_not_authorized(self):
        p=self.run_plan(bytes_per_second=100*1024**2,requests_per_second=300,measured_lab=True)
        self.assertEqual(p["state"],"SYNTHETIC_FITS_NOT_AUTHORIZED")
        self.assertEqual(p["retention_days"],30)
        self.assertTrue(p["production_gates"])

class LargeResume(ResumeFixture):
    def test_5500_blob_interrupted_resume(self):
        # 5500 tiny fictitious contents exercise receipt scale, not wire throughput.
        items={("blob","production/synthetic-%05d"%i,"v1",1024):
               (i.to_bytes(4,"big")*256) for i in range(5500)}
        original=f.FixtureSnapshot(f.fixture_contents(items))
        horizon=f.due(31)
        attempt=f.checkpoint()
        journal=self.make_journal(original,horizon)
        self.interrupt_after(original,2500)
        started=time.monotonic()
        try:
            with self.assertRaisesRegex(GateError,"fixture_interrupted"):
                self.build(original,checkpoint=attempt,horizon=horizon,shard_size=MAX_SHARD,resume_journal=journal)
        finally:
            journal.close()
        self.assertFalse(self.store.root_keys())
        frozen=f.FixtureSnapshot(f.fixture_contents(items))
        first_parts=self.store.actual_data_puts
        # Reuse only independent exact lock proof. Intentionally shorten a
        # previously written object so it must be copied once under new key.
        old=self.store.actual_data_refs()[-1]
        self.store.proofs[(old.key,old.version)]["retain_until"]=f.due(1)
        journal=self.make_journal(frozen,horizon)
        try:
            r,stats=self.build(frozen,horizon=horizon,shard_size=MAX_SHARD,resume_journal=journal)
            self.assertEqual(stats["resumed"],2499)
            self.assertEqual(stats["copied"],len(frozen.items)-2499)
            self.assertEqual(self.store.actual_data_puts-first_parts,len(frozen.items)-2499)
        finally: journal.close()
        sink=f.StagingSink()
        self.verify(r,sink=sink)
        self.assertTrue(sink.committed)
        self.assertEqual(sink.finished,frozen.expected())
        self.assertEqual(len(self.store.root_keys()),1)
        # A committed marker may not be repeated on restart.
        journal=self.make_journal(frozen,horizon)
        try:
            with self.assertRaisesRegex(GateError,"marker_reconcile_required|resume_already_committed"):
                self.build(frozen,horizon=horizon,shard_size=MAX_SHARD,resume_journal=journal)
        finally: journal.close()
        print("SYNTHETIC CMS 5500+base objects resume, proof, 30d horizon, full independent readback",
              round(time.monotonic()-started,3),"seconds; not B2 throughput")

if __name__=="__main__":
    suite=unittest.TestSuite()
    suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(PlanTest))
    suite.addTest(LargeResume("test_5500_blob_interrupted_resume"))
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
