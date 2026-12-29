import unittest
from backup_schema2_prototype import Item
from schema2_capacity import estimate_first_full,aggregate_sensitivity,GIB

class CapacityTest(unittest.TestCase):
    def test_large_source_bounded_and_current_timeout_not_silently_raised(self):
        native=tuple(Item(k,"native/"+k,"synthetic-sha",50) for k in
                     ("native_manifest","native_chunk","backup_key","blob_key","config_capsule"))
        entries=iter(native+(Item("blob","production/large","v1",104151692),))
        plan=estimate_first_full(entries,free_bytes=187*GIB,bytes_per_second=256*1024,
                                 requests_per_second=10,timeout_seconds=600,
                                 storage_usd_per_gb_month="0.01",blended_request_usd_per_1000="0.004")
        self.assertEqual(plan["parts"],9)
        self.assertEqual(plan["largest"],104151692)
        self.assertIn("time_window_estimate",plan["issues"])
        self.assertEqual(plan["timeout_seconds"],600)
        self.assertFalse(plan["eligible_for_benchmark"])
        self.assertEqual(plan["disk_reserve_bytes"],20*GIB)
    def test_aggregate_is_assumption_and_cost_sensitivity(self):
        p=aggregate_sensitivity(assumed_blob_count=776201,
                                assumed_total_blob_bytes=175887326390,
                                changed_bytes_per_day=1758873263)
        self.assertEqual(p["mode"],"ILLUSTRATIVE_ASSUMPTION_NOT_READINESS")
        self.assertEqual(p["full_retained_payload_bytes"],5276619791700)
        self.assertEqual(p["ideal_verified_dedup_retained_payload_bytes"],226894651017)
        self.assertGreater(p["possible_parts_upper"],776201)

if __name__=="__main__":
    unittest.main(verbosity=2)
