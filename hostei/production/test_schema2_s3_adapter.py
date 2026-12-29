"""Moto and botocore Stubber tests. No B2 network or real credentials."""
import base64
from datetime import datetime, timezone, timedelta
import hashlib
import io
import os
import unittest
import uuid
import tempfile
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.stub import Stubber
from botocore.response import StreamingBody

from backup_schema2_prototype import (
    GateError, Item, digest_bytes, iso, utc, get_checked, checkpoint_prefix
)
from schema2_s3_adapter import (
    S3BackupWriter, S3BackupReader, S3SourceReader, WriterWithCustodyProof
)

from schema2_b2_lab_probe import write_probe, verify_probe, writer_cannot_read

INSTALL="schema2_synthetic"
MODE="COMPLIANCE"
BACKUP="schema2-backup-fixture"
ACTIVE="schema2-active-fixture"

def client(role):
    return boto3.client("s3",endpoint_url="http://127.0.0.1:5000",region_name="us-east-1",
                        aws_access_key_id="fixture-"+role,aws_secret_access_key="synthetic-"+role,
                        config=Config(s3={"addressing_style":"path"},retries={"total_max_attempts":1,"mode":"standard"}))

def key():
    return checkpoint_prefix(INSTALL,datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+uuid.uuid4().hex)+"data/00000001/00000.part"

def horizon():
    return iso(datetime.now(timezone.utc)+timedelta(days=31))

def status(**kw):
    return dict(ResponseMetadata={"HTTPStatusCode":200},**kw)

class StubGateTest(unittest.TestCase):
    def test_writer_put_md5_mode_version_and_denied_retry_or_scope(self):
        c=client("writer");writer=S3BackupWriter(c,BACKUP,INSTALL,fixture=True)
        k=key();d=b"opaque synthetic";h=horizon()
        kwargs=dict(Bucket=BACKUP,Key=k,Body=d,ContentLength=len(d),
                    ContentMD5=base64.b64encode(hashlib.md5(d,usedforsecurity=False).digest()).decode(),
                    ObjectLockMode=MODE,ObjectLockRetainUntilDate=utc(h))
        with Stubber(c) as stub:
            stub.add_response("put_object",status(VersionId="exact-v1"),kwargs)
            ref=writer.put_lock(k,d,digest_bytes(d),MODE,h)
            self.assertEqual(ref.version,"exact-v1")
            # Missing VersionId cannot serve as proof.
            stub.add_response("put_object",status(),kwargs)
            with self.assertRaisesRegex(GateError,"s3_exact_version_required"):
                writer.put_lock(k,d,digest_bytes(d),MODE,h)
            stub.assert_no_pending_responses()
        with self.assertRaisesRegex(GateError,"scope"):
            writer.put_lock("checkpoints/another-installation/not-allowed",d,digest_bytes(d),MODE,h)
        ordinary=boto3.client("s3",endpoint_url="http://127.0.0.1:5000",region_name="us-east-1",
                             aws_access_key_id="fixture",aws_secret_access_key="synthetic")
        with self.assertRaisesRegex(GateError,"automatic_retries_disabled"):
            S3BackupWriter(ordinary,BACKUP,INSTALL,fixture=True)
    def test_head_pinned_version_and_explicit_retention_fallback(self):
        c=client("reader");reader=S3BackupReader(c,BACKUP,INSTALL,fixture=True)
        k=key();h=horizon();kwargs=dict(Bucket=BACKUP,Key=k,VersionId="v1")
        with Stubber(c) as stub:
            stub.add_response("head_object",status(ContentLength=4,VersionId="v1"),kwargs)
            stub.add_response("get_object_retention",status(Retention={"Mode":MODE,"RetainUntilDate":utc(h)}),kwargs)
            self.assertEqual(reader.prove(k,"v1"),dict(key=k,version="v1",size=4,mode=MODE,retain_until=h))
            stub.add_response("head_object",status(ContentLength=4,VersionId="wrong"),kwargs)
            with self.assertRaisesRegex(GateError,"head_version_size_mismatch"):
                reader.prove(k,"v1")
            stub.add_response("head_object",status(ContentLength=4,VersionId="v1"),kwargs)
            stub.add_response("get_object_retention",status(),kwargs)
            with self.assertRaisesRegex(GateError,"retention_proof_missing"):
                reader.prove(k,"v1")
            stub.add_response("get_object",status(VersionId="wrong",ContentLength=4,Body=StreamingBody(io.BytesIO(b"abcd"),4)),kwargs)
            with self.assertRaisesRegex(GateError,"get_exact_version_or_size"):
                reader.read(k,"v1")
            stub.assert_no_pending_responses()
        with self.assertRaisesRegex(GateError,"read_only"):
            reader.put_lock(k,b"x","",MODE,h)

class MotoRoleTest(unittest.TestCase):
    def test_separate_versioned_source_and_locked_backup(self):
        setup=client("setup")
        setup.create_bucket(Bucket=ACTIVE)
        setup.put_bucket_versioning(Bucket=ACTIVE,VersioningConfiguration={"Status":"Enabled"})
        setup.create_bucket(Bucket=BACKUP,ObjectLockEnabledForBucket=True)
        setup.put_bucket_versioning(Bucket=BACKUP,VersioningConfiguration={"Status":"Enabled"})
        src=client("source");opaque=S3SourceReader(src,ACTIVE,fixture=True)
        old=setup.put_object(Bucket=ACTIVE,Key="production/fixture",Body=b"old")
        new=setup.put_object(Bucket=ACTIVE,Key="production/fixture",Body=b"new")
        setup.put_object(Bucket=ACTIVE,Key="unrelated/ignored",Body=b"not in scope")
        self.assertNotEqual(old["VersionId"],new["VersionId"])
        inventory=list(opaque.list_stable_latest())
        self.assertEqual(inventory,[Item("blob","production/fixture",new["VersionId"],3)])
        old_item=Item("blob","production/fixture",old["VersionId"],3)
        self.assertTrue(opaque.prove_exact(old_item))
        ver,stream=opaque.read(old_item)
        self.assertEqual(ver,old["VersionId"]);self.assertEqual(stream.read(),b"old");stream.close()
        ver,stream=opaque.read(inventory[0])
        self.assertEqual(ver,new["VersionId"]);self.assertEqual(stream.read(),b"new");stream.close()
        with self.assertRaisesRegex(GateError,"scope"):
            opaque.read(Item("blob","unrelated/ignored","fake",1))

        writer=S3BackupWriter(client("writer"),BACKUP,INSTALL,fixture=True)
        reader=S3BackupReader(client("recovery"),BACKUP,INSTALL,fixture=True)
        w=WriterWithCustodyProof(writer,reader) # direct proof only in isolated tests
        h=horizon();k=key();d=b"opaque versioned backup"
        ref=w.put_lock(k,d,digest_bytes(d),MODE,h)
        self.assertEqual(w.prove(k,ref.version)["mode"],MODE)
        self.assertEqual(get_checked(reader,ref,MODE,h,1024),d)
        with self.assertRaisesRegex(GateError,"writer_cannot_read"):
            w.read(k,ref.version)
        with self.assertRaisesRegex(GateError,"ref|proof_retention_short"):
            get_checked(reader,ref,MODE,iso(utc(h)+timedelta(days=1)),1024)
        # Only this synthetic fixture: permanent removal must invalidate the
        # captured source version, even while a different latest exists.
        setup.delete_object(Bucket=ACTIVE,Key="production/fixture",VersionId=old["VersionId"])
        with self.assertRaises(GateError):
            opaque.prove_exact(old_item)
        with self.assertRaises(GateError):
            opaque.read(old_item)
        self.assertTrue(opaque.prove_exact(inventory[0]))
        with tempfile.TemporaryDirectory() as tmp:
            journal=Path(tmp)/"receipt.jsonl";run_id=uuid.uuid4().hex
            write_probe(writer,INSTALL,run_id,MODE,30,journal)
            result=verify_probe(reader,INSTALL,run_id,journal)
            self.assertEqual(result["state"],"LAB_PROVIDER_VERSION_LOCK_HASH_VERIFIED")
            self.assertEqual(result["bytes"],3*65536)
            self.assertFalse(result["source_no_purge_proved"])
            with self.assertRaises(FileExistsError):
                write_probe(writer,INSTALL,run_id,MODE,30,journal)
            # Moto does not emulate separate B2 IAM; it must not pass a deny check.
            with self.assertRaisesRegex(GateError,"writer_has_read_permission"):
                writer_cannot_read(writer,INSTALL,run_id,journal)
            with self.assertRaises(GateError):
                verify_probe(reader,INSTALL,uuid.uuid4().hex,journal)
        setup.delete_object(Bucket=ACTIVE,Key="production/fixture")
        with self.assertRaisesRegex(GateError,"delete_marker"):
            list(opaque.list_stable_latest())

if __name__=="__main__":
    assert os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
    unittest.main(verbosity=2)
