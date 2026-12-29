"""Synthetic durable interruption/resume and ambiguous marker checks."""
import os
import sqlite3
from pathlib import Path
import unittest

from backup_schema2_prototype import GateError
from schema2_resume_journal import ResumeJournal,binding_doc
import test_backup_schema2_prototype as f

class ResumeFixture(f.TestSchema2):
    def make_journal(self,snapshot,horizon):
        path=self.d/"resume.sqlite"
        key=self.d/"hmac.key"
        if not key.exists():
            key.write_bytes(os.urandom(32));key.chmod(0o600)
        binding=binding_doc(f.INSTALL,snapshot.digest,f.MODE,horizon,4096,f.IMAGES)
        return ResumeJournal(path,key,binding)

    def interrupt_after(self,snapshot,n):
        def interrupted():
            yield from snapshot.items[:n]
            raise GateError("fixture_interrupted")
        snapshot.entries=interrupted

    def test_resume_verified_records_and_fresh_attempt(self):
        spec=f.FixtureSnapshot(f.fixture_contents())
        h=f.due(31);attempt=f.checkpoint()
        journal=self.make_journal(spec,h)
        self.interrupt_after(spec,4)
        try:
            with self.assertRaisesRegex(GateError,"fixture_interrupted"):
                self.build(spec,checkpoint=attempt,horizon=h,resume_journal=journal)
        finally:journal.close()
        self.assertFalse(self.store.root_keys())
        source_full=f.FixtureSnapshot(f.fixture_contents())
        with_parts=self.store.actual_data_puts
        journal=self.make_journal(source_full,h)
        try:
            with self.assertRaisesRegex(GateError,"resume_attempt_reuse_forbidden"):
                self.build(source_full,checkpoint=attempt,horizon=h,resume_journal=journal)
            # All four completed records are authenticated, but force one
            # actual retention to fall short: it must be copied again.
            p=self.store.actual_data_refs()[0]
            self.store.proofs[(p.key,p.version)]["retain_until"]=f.due(1)
            receipt,stats=self.build(source_full,horizon=h,resume_journal=journal)
            self.assertEqual(stats["resumed"],3)
            self.assertEqual(stats["copied"],len(source_full.items)-3)
            self.assertGreater(self.store.actual_data_puts,with_parts)
        finally:journal.close()
        sink=f.StagingSink();self.verify(receipt,sink=sink)
        self.assertTrue(sink.committed);self.assertEqual(sink.finished,source_full.expected())
        journal=self.make_journal(source_full,h)
        try:
            self.assertEqual(journal.committed,receipt)
            with self.assertRaisesRegex(GateError,"marker_reconcile_required|resume_already_committed"):
                self.build(source_full,horizon=h,resume_journal=journal)
        finally:journal.close()
        self.assertEqual(len(self.store.root_keys()),1)

    def test_marker_ambiguous_put_blocks_restart_and_rollback(self):
        spec=f.FixtureSnapshot(f.fixture_contents());h=f.due(31)
        original=self.store.put_lock
        def ambiguous(key,*args):
            result=original(key,*args) # provider accepted but client lost response
            if key.endswith("COMPLETE.json"):
                raise GateError("fixture_ambiguous_put")
            return result
        self.store.put_lock=ambiguous
        journal=self.make_journal(spec,h)
        try:
            with self.assertRaisesRegex(GateError,"fixture_ambiguous_put"):
                self.build(spec,horizon=h,resume_journal=journal)
        finally:journal.close()
        roots=self.store.root_keys();self.assertEqual(len(roots),1)
        self.store.put_lock=original
        journal=self.make_journal(spec,h)
        try:
            self.assertIsNone(journal.committed)
            with self.assertRaisesRegex(GateError,"marker_reconcile_required"):
                self.build(spec,horizon=h,resume_journal=journal)
        finally:journal.close()
        self.assertEqual(self.store.root_keys(),roots)
        # Simulate truncating valid journal tail before marker intent event.
        # External durable marker guard survives rollback; cannot retry.
        with sqlite3.connect(self.d/"resume.sqlite") as db:
            db.execute("DELETE FROM events WHERE seq=(SELECT MAX(seq) FROM events)")
        with self.assertRaisesRegex(GateError,"marker_reconcile_required"):
            self.make_journal(spec,h)

    def test_tampered_journal_binding_and_privacy(self):
        spec=f.FixtureSnapshot(f.fixture_contents());h=f.due(31)
        self.interrupt_after(spec,1)
        journal=self.make_journal(spec,h)
        try:
            with self.assertRaisesRegex(GateError,"fixture_interrupted"):
                self.build(spec,horizon=h,resume_journal=journal)
        finally:journal.close()
        changed=f.fixture_contents({("blob","production/changed","v2",3):b"xyz"})
        with self.assertRaisesRegex(GateError,"resume_binding_mismatch"):
            self.make_journal(f.FixtureSnapshot(changed),h)
        # Mutation of completed signed record, even with structurally valid
        # JSON, must fail before any later backup copy.
        with sqlite3.connect(self.d/"resume.sqlite") as db:
            db.execute("UPDATE events SET mac=? WHERE seq=(SELECT MAX(seq) FROM events)",("0"*64,))
        with self.assertRaisesRegex(GateError,"resume_journal_authentication_failed"):
            self.make_journal(f.FixtureSnapshot(f.fixture_contents()),h)
        self.assertEqual(self.store.root_keys(),set())
        self.assertEqual((self.d/"resume.sqlite").stat().st_mode&0o077,0)

if __name__=="__main__":
    unittest.main(verbosity=2)
