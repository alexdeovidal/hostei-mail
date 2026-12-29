import datetime as dt
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import threading
import time
import unittest
import state_backup as b
import state_reader as reader
from unittest.mock import patch

class FakeS3:
    """Synthetic object store models exact version, retention, and response-loss."""
    def __init__(self):self.objects={};self.puts=0;self.lose_ack_at=None;self.fail_at=None
    def put_object(self,**k):
        self.puts+=1
        if self.fail_at==self.puts:raise OSError("synthetic transport failure")
        v=f"version-{self.puts}"
        assert k["Bucket"]==b.BUCKET and k["Key"].startswith(b.PREFIX)
        assert k["ObjectLockMode"]=="COMPLIANCE"
        assert k["ContentLength"]==len(k["Body"])
        assert k["ContentMD5"]==__import__("base64").b64encode(hashlib.md5(k["Body"],usedforsecurity=False).digest()).decode()
        self.objects[(k["Key"],v)]={"VersionId":v,"ObjectLockMode":k["ObjectLockMode"],"ObjectLockRetainUntilDate":k["ObjectLockRetainUntilDate"],"ContentLength":len(k["Body"]),"Body":k["Body"]}
        if self.lose_ack_at==self.puts:raise OSError("synthetic lost acknowledgment")
        return {"ResponseMetadata":{"HTTPStatusCode":200},"VersionId":v}
    def get_object(self,**k):
        assert k["Bucket"]==b.BUCKET
        item=self.objects[(k["Key"],k["VersionId"])].copy()
        item["Body"]=io.BytesIO(item["Body"]);return item

class BackupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys=tempfile.TemporaryDirectory();d=Path(cls.keys.name)
        cls.cert=d/"cert.pem";cls.key=d/"private.pem";cls.wrong=d/"wrong.pem";cls.wrong_cert=d/"wrong-cert.pem"
        for cert,key in [(cls.cert,cls.key),(cls.wrong_cert,cls.wrong)]:
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","3","-subj","/CN=synthetic-only","-out",str(cert),"-keyout",str(key)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
        cls.fp=b.cert_fingerprint(cls.cert)
    @classmethod
    def tearDownClass(cls):cls.keys.cleanup()
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.base=Path(self.tmp.name)
        self.root=self.base/"volume";self.root.mkdir();(self.root/"state").mkdir()
        (self.root/"state"/"state.json").write_text('{"account":"fixture@example.invalid","avatar":"fake"}')
        (self.root/"state"/"audit.log").write_text("sample log\n")
        (self.root/"state"/"empty").mkdir()
        self.journal=self.base/"journal";self.journal.mkdir(mode=0o700)
        self.when=dt.datetime(2026,12,29,23,10,tzinfo=dt.timezone.utc)
    def tearDown(self):self.tmp.cleanup()
    def replace(self,value):
        p=self.root/"state"/"state.json";tmp=p.with_suffix(".json.replace.tmp")
        tmp.write_text(json.dumps({"generation":value}));os.replace(tmp,p)
    def test_round_trip_and_transients(self):
        (self.root/"state"/"state.json.tmp").write_bytes(b"torn")
        lock=self.root/"state"/"state.json.write-lock";lock.mkdir();(lock/"holder").mkdir()
        captured=b.capture(self.root)
        self.assertNotIn("state/state.json.tmp",captured["entries"])
        self.assertNotIn("state/state.json.write-lock",captured["entries"])
        raw=b.archive(captured)
        cipher=b.encrypt(raw,self.cert,self.fp);self.assertNotIn(b"fixture@example.invalid",cipher)
        decoded=b.decrypt_fixture(cipher,self.cert,self.key);self.assertEqual(raw,decoded)
        dest=self.base/"restore";self.assertEqual(b.restore_fixture(decoded,dest),4)
        self.assertEqual((dest/"state"/"state.json").read_bytes(),(self.root/"state"/"state.json").read_bytes())
        self.assertEqual((dest/"state"/"audit.log").read_bytes(),b"sample log\n")
        self.assertTrue((dest/"state"/"empty").is_dir())
        self.assertFalse((dest/"state"/"state.json.tmp").exists())
        self.assertEqual((dest/"state"/"state.json").stat().st_mode&0o777,0o600)
        with self.assertRaises(b.Gate):b.restore_fixture(decoded,dest)
        with self.assertRaises(b.Gate):b.decrypt_fixture(cipher,self.wrong_cert,self.wrong)
        corrupt=bytearray(cipher);corrupt[-15]^=1
        with self.assertRaises(b.Gate):b.decrypt_fixture(bytes(corrupt),self.cert,self.key)
    def test_concurrent_rename_retries(self):
        calls=[]
        def between(i):
            calls.append(i)
            if i==0:self.replace(3)
        snap=b.capture(self.root,between=between)
        self.assertGreaterEqual(len(calls),2)
        self.assertEqual(json.loads(snap["entries"]["state/state.json"]["data"])["generation"],3)
        with self.assertRaisesRegex(b.Gate,"no_stable"):
            b.capture(self.root,attempts=3,between=lambda i:self.replace(i+20))
    def test_concurrent_append_and_atomic_writer_no_pause(self):
        stop=threading.Event();progress=[0]
        def writer():
            for i in range(80):
                if stop.is_set():break
                self.replace(i)
                with open(self.root/"state"/"audit.log","a") as f:f.write("synthetic\n")
                progress[0]+=1;time.sleep(.002)
        w=threading.Thread(target=writer);w.start()
        try:
            try:
                snap=b.capture(self.root,attempts=4)
                b.validate_archive(b.archive(snap))
            except b.Gate as e:self.assertIn(str(e),("no_stable_two_scan_snapshot","snapshot_deadline"))
        finally:w.join(3);stop.set()
        self.assertEqual(progress[0],80)
        self.assertEqual(json.loads(b.capture(self.root)["entries"]["state/state.json"]["data"])["generation"],79)
    def test_symlink_hardlink_limits(self):
        link=self.root/"symlink";link.symlink_to("/etc/passwd")
        with self.assertRaisesRegex(b.Gate,"symlink"):b.capture(self.root)
        link.unlink();os.link(self.root/"state"/"state.json",self.root/"hard")
        with self.assertRaisesRegex(b.Gate,"hardlink"):b.capture(self.root)
        (self.root/"hard").unlink()
        with self.assertRaisesRegex(b.Gate,"byte_limit"):b.capture(self.root,max_bytes=5)
        with self.assertRaises(b.Gate):b.capture(self.root,max_files=2)
    def test_daily_marker_version_and_idempotent(self):
        s=FakeS3();result=b.daily(self.root,self.journal,self.cert,self.fp,s,when=self.when)
        self.assertEqual(result["status"],"complete");self.assertEqual(s.puts,2)
        self.assertEqual(b.daily(self.root,self.journal,self.cert,self.fp,s,when=self.when)["status"],"already_complete")
        self.assertEqual(s.puts,2)
        receipt=result["receipt"];self.assertEqual(receipt["archive"]["key"],b.PREFIX+"2026-12-29/state.cms")
        self.assertEqual(receipt["marker"]["key"],b.PREFIX+"2026-12-29/complete.cms")
        self.assertEqual(dt.datetime.fromisoformat(receipt["archive"]["retain_until"])-self.when,dt.timedelta(days=30))
        dest=self.base/"verified-restore"
        self.assertEqual(b.verify_restore(s,receipt,self.cert,self.key,dest),4)
        self.assertEqual((dest/"state"/"state.json").read_bytes(),(self.root/"state"/"state.json").read_bytes())
        # Reader refuses tampering, missing version, wrong retention or marker mismatch.
        k=(receipt["archive"]["key"],receipt["archive"]["version_id"]); item=s.objects[k];keep=item["Body"]
        item["Body"]=keep[:-1]+bytes([keep[-1]^1])
        with self.assertRaisesRegex(b.Gate,"remote_ciphertext_mismatch"):b.verify_restore(s,receipt,self.cert,self.key,self.base/"bad")
        item["Body"]=keep;keepret=item["ObjectLockRetainUntilDate"];item["ObjectLockRetainUntilDate"]-=dt.timedelta(days=1)
        with self.assertRaisesRegex(b.Gate,"retention_mismatch"):b.verify_restore(s,receipt,self.cert,self.key,self.base/"bad2")
        item["ObjectLockRetainUntilDate"]=keepret
        with self.assertRaises(KeyError):b.get_version(s,{**receipt["archive"],"version_id":"missing"})
    def test_independent_reader_memory_only_and_exact_scope(self):
        s=FakeS3();result=b.daily(self.root,self.journal,self.cert,self.fp,s,when=self.when)
        raw,count=reader.verify(s,result["receipt"],self.cert,self.key)
        self.assertEqual(count,4);self.assertEqual(b.validate_archive(raw)[1]["state/state.json"]["data"],(self.root/"state"/"state.json").read_bytes())
        creds=self.base/"reader.env";creds.write_text("B2_APP_KEY_ID=syntheticId\nB2_APP_KEY=fixture/key+only\n");creds.chmod(0o600)
        scope=reader.ScopedCurlReader(creds,self.journal)
        with patch.object(reader.subprocess,"run") as run:
            with self.assertRaises(b.Gate):scope.get_object(Bucket=b.BUCKET,Key="checkpoints/other/secret",VersionId="fake-123")
            run.assert_not_called()
        seen=[]
        def fake_call(args,**kw):
            self.assertIn("--aws-sigv4",args);self.assertIn("--config",args);self.assertIn("--max-filesize",args)
            self.assertNotIn("syntheticId",str(args));self.assertNotIn("fixture/key+only",str(args))
            self.assertIn(b'syntheticId:fixture/key+only',kw["input"])
            self.assertTrue(args[-1].endswith("state.cms?versionId=version-1"))
            p=Path(args[args.index("--dump-header")+1]);p.write_text("HTTP/2 200\nContent-Length: 3\nx-amz-version-id: version-1\nx-amz-object-lock-mode: COMPLIANCE\nx-amz-object-lock-retain-until-date: 2027-01-28T00:00:00Z\n")
            Path(args[args.index("--output")+1]).write_bytes(b"abc")
            seen.append(True)
            return subprocess.CompletedProcess(args,0,b"200",b"")
        with patch.object(reader.subprocess,"run",side_effect=fake_call):
            item=scope.get_object(Bucket=b.BUCKET,Key=b.PREFIX+"2026-12-29/state.cms",VersionId="version-1")
            self.assertEqual(item["Body"].read(),b"abc")
        self.assertEqual(seen,[True])
    def test_ambiguous_ack_never_retries_or_marks_complete(self):
        for failed in (1,2):
            j=self.base/f"journal-{failed}";j.mkdir(mode=0o700)
            s=FakeS3();s.lose_ack_at=failed
            with self.assertRaises(OSError):b.daily(self.root,j,self.cert,self.fp,s,when=self.when)
            n=s.puts;self.assertEqual(n,failed)
            with self.assertRaisesRegex(b.Gate,"ambiguous_write_reconcile"):b.daily(self.root,j,self.cert,self.fp,s,when=self.when)
            self.assertEqual(s.puts,n)
            self.assertNotEqual(json.loads((j/"2026-12-29.json").read_text())["phase"],"complete")
    def test_no_stable_snapshot_never_uploads(self):
        s=FakeS3()
        def reject(_):raise b.Gate("no_stable_two_scan_snapshot")
        with self.assertRaises(b.Gate):b.daily(self.root,self.journal,self.cert,self.fp,s,when=self.when,capture_fn=reject)
        self.assertEqual(s.puts,0)
        self.assertFalse((self.journal/"2026-12-29.json").exists())
    def test_malicious_archive_is_rejected_before_restore(self):
        out=io.BytesIO()
        with tarfile.open(fileobj=out,mode="w:gz") as t:
            i=tarfile.TarInfo("state/../../escape");i.mode=0o600;i.size=1;t.addfile(i,io.BytesIO(b"x"))
        dest=self.base/"never-created"
        with self.assertRaises(b.Gate):b.restore_fixture(out.getvalue(),dest)
        self.assertFalse(dest.exists())
        # Wrong certificate fingerprint fail closed.
        with self.assertRaisesRegex(b.Gate,"custody_cert_mismatch"):
            b.encrypt(b"synthetic",self.cert,"0"*64)

if __name__=="__main__":unittest.main(verbosity=2)
