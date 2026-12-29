import os
import pathlib
import tempfile
import threading
import unittest

from autonomous_storage_guard import (StorageAdmission, WindowStopped, ScanRequired,
    publish_status, read_status)

class TestGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = pathlib.Path(self.tmp.name)
        self.uid = os.geteuid()
        self.now = 1_000_000_000_000
        self.deadline = self.now + 300_000_000_000
        self.window = "fixture-window-0001"
        self.seq = 0
        self.publish(versions=1000)

    def tearDown(self):
        self.tmp.cleanup()

    def publish(self, versions=1000, markers=0, **kwargs):
        self.now += 10_000_000
        self.seq += 1
        o = dict(windowId=self.window, deadlineNs=self.deadline, sequence=self.seq,
                 startedNs=self.now - 1_000_000, finishedNs=self.now,
                 versions=versions, deleteMarkers=markers,
                 latest=versions, ok=True)
        o.update(kwargs)
        publish_status(self.path, o, self.uid)
        return o

    def guard(self, cap=1000, baseline=1000):
        return StorageAdmission(self.path, self.window, self.deadline, baseline, cap,
                                owner_uid=self.uid, clock=lambda:self.now)

    def drained(self, g, n):
        t = g.reserve(n)
        self.now += 1
        g.release(t, success=True)
        return t

    def test_cadence_only_post_drain(self):
        g = self.guard()
        self.assertEqual(g.check()["versionsAndMarkers"], 1000)
        for _ in range(3):
            self.drained(g, 128)
        # This scan starts while another request is in flight.
        t = g.reserve(128)
        self.publish(versions=1384)
        self.assertEqual(g.check()["sinceDrainedScan"], 512)
        self.now += 1
        g.release(t, success=True)
        self.assertEqual(g.check()["sinceDrainedScan"], 512)
        with self.assertRaises(ScanRequired): g.reserve(1)
        self.publish(versions=1512)
        self.assertEqual(g.check()["sinceDrainedScan"], 0)
        self.drained(g, 128)
        self.assertEqual(g.admitted, 640)

    def test_concurrency_and_hard_caps(self):
        g = self.guard(cap=600)
        b = threading.Barrier(9)
        lock = threading.Lock()
        tickets, held, unexpected = [], [], []
        def work():
            b.wait()
            try:
                t = g.reserve(128)
                with lock: tickets.append(t)
            except ScanRequired:
                with lock: held.append(True)
            except BaseException as e:
                with lock: unexpected.append(type(e).__name__)
        ts = [threading.Thread(target=work) for _ in range(8)]
        for t in ts:t.start()
        b.wait()
        for t in ts:t.join()
        self.assertEqual((len(tickets), len(held), unexpected), (2,6,[]))
        self.assertEqual(len(set(tickets)), 2)
        for t in tickets:g.release(t, success=True)
        for _ in range(2):self.drained(g,128)
        with self.assertRaises(ScanRequired):g.reserve(1)
        self.publish(versions=1512)
        self.drained(g,88)
        with self.assertRaises(WindowStopped):g.reserve(1)
        self.assertTrue(g.stopped)
        self.assertEqual(g.admitted,600)

    def test_no_refund_failed_ack(self):
        g = self.guard()
        t = g.reserve(32)
        with self.assertRaises(WindowStopped):g.release(t,success=False)
        self.publish(versions=1032)
        with self.assertRaises(WindowStopped):g.reserve(32)
        self.assertEqual(g.admitted,32)
        self.assertEqual(g.reason,"ambiguous_or_failed_request")

    def test_stale_and_sticky(self):
        g = self.guard()
        g.check()
        self.now += 15_000_000_001
        with self.assertRaises(WindowStopped):g.check()
        self.publish()
        with self.assertRaises(WindowStopped):g.reserve(1)

    def test_unhealthy_missing_identity_deadline(self):
        for change in (dict(ok=False),dict(windowId="fixture-window-0002"),
                       dict(deadlineNs=self.deadline+1),dict(startedNs=self.now+100_000_000,finishedNs=self.now+100_000_000)):
            with self.subTest(change=change):
                self.publish(**change)
                with self.assertRaises(WindowStopped):self.guard().check()
        self.publish()
        g=self.guard()
        self.path.joinpath("status.json").unlink()
        with self.assertRaises(WindowStopped):g.reserve(1)
        self.publish()
        g=self.guard()
        self.now=self.deadline
        with self.assertRaises(WindowStopped):g.reserve(1)

    def test_versions_markers_ceiling_and_pessimistic_reserve(self):
        self.publish(versions=5394)
        with self.assertRaises(ValueError):self.guard(cap=4000, baseline=5394)
        g=self.guard(cap=3352,baseline=5394)
        g.check()
        self.publish(versions=5649)
        with self.assertRaises(WindowStopped):g.reserve(1)
        # Marker counts must be included, not only latest.
        self.publish(versions=5394,markers=1)
        with self.assertRaises(WindowStopped):self.guard(cap=3352,baseline=5394).check()
        self.publish(versions=8999)
        g=self.guard(cap=1,baseline=8999)
        g.check()
        self.publish(versions=8999,markers=1)
        with self.assertRaises(WindowStopped):g.reserve(1)

    def test_sequence_rollback_replay_version_decrease_and_time_rollback(self):
        for mutation in (dict(sequence=1),dict(versions=999,latest=999),
                         dict(startedNs=1,finishedNs=1)):
            with self.subTest(mutation=mutation):
                self.publish()
                g=self.guard()
                g.check()
                self.publish(**mutation)
                with self.assertRaises(WindowStopped):g.check()
        self.publish()
        g=self.guard()
        g.check()
        self.publish(sequence=self.seq, versions=1001,latest=1001)
        with self.assertRaises(WindowStopped):g.check()
        self.publish()
        g=self.guard();g.check()
        self.now -= 1
        with self.assertRaises(WindowStopped):g.check()

    def test_file_security_and_duplicate_keys(self):
        g=self.guard()
        self.path.joinpath("status.json").chmod(0o666)
        with self.assertRaises(WindowStopped):g.check()
        self.publish()
        self.path.chmod(0o777)
        try:
            with self.assertRaises(WindowStopped):self.guard().check()
        finally:self.path.chmod(0o700)
        self.publish()
        status=self.path.joinpath("status.json")
        other=self.path.joinpath("other.json")
        status.rename(other);status.symlink_to(other)
        with self.assertRaises(WindowStopped):self.guard().check()
        status.unlink()
        status.write_text('{"windowId":"first","windowId":"second"}')
        status.chmod(0o444)
        with self.assertRaises(ValueError):read_status(self.path,self.uid)

    def test_oversize_invalid_release(self):
        g=self.guard()
        with self.assertRaises(WindowStopped):g.reserve(129)
        g=self.guard()
        with self.assertRaises(WindowStopped):g.release(1,success=True)

    def test_monitor_update_during_inflight_counts_conservatively(self):
        g=self.guard()
        t=g.reserve(128)
        self.publish(versions=1500)
        g.check()
        g.release(t,success=True)
        self.assertEqual(g.check()["sinceDrainedScan"],128)
        self.publish(versions=1500)
        self.assertEqual(g.check()["sinceDrainedScan"],0)

if __name__=="__main__":
    unittest.main()
