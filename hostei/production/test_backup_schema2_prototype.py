"""Only synthetic files, local fake version store and generated CMS keys.
No network, no production credentials, no Stalwart/B2 deployment."""
import copy
from datetime import datetime, timezone, timedelta
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
import uuid

from backup_schema2_prototype import (
    GateError, Ref, Item, CmsSealer, CmsOpener, VerifiedCatalog,
    build_checkpoint, verify_checkpoint, catalog_sign_verified,
    ShardWriter, read_shards, MAX_PART, MAX_ROOT, MAX_SHARD, MOTOR_ID, WEB_ID,
    canon, digest_bytes, iso, checkpoint_prefix, scope
)

INSTALL="synthetic_mail"
IMAGES={"motor":MOTOR_ID,"webmail":WEB_ID}
MODE="COMPLIANCE"

def due(days):
    return iso(datetime.now(timezone.utc)+timedelta(days=days))

def checkpoint():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+uuid.uuid4().hex

def run(*args):
    subprocess.run(args,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=60)

class FakeStore:
    """Synthetic immutable exact-version adapter, with separate proof state.
    NOT an implementation of B2/IAM or real Object Lock."""
    def __init__(self,root):
        self.root=root;root.mkdir()
        self.records={};self.proofs={};self.keys=set()
        self.force_short=False;self.max_write=0;self.actual_data_puts=0
    def put_lock(self,key,data,sha256,mode,horizon):
        if key in self.keys or digest_bytes(data)!=sha256:
            raise GateError("fixture_duplicate_or_bad_put")
        version=uuid.uuid4().hex
        ref=Ref(key,version,len(data),sha256,mode,horizon)
        file=self.root/version
        file.write_bytes(data)
        self.records[(key,version)]=(file,ref)
        self.proofs[(key,version)]=dict(key=key,version=version,size=len(data),
             mode=mode,retain_until=due(1) if self.force_short else horizon)
        self.keys.add(key)
        self.max_write=max(self.max_write,len(data))
        if "/data/" in key:
            self.actual_data_puts+=1
        return ref
    def prove(self,key,version):
        if (key,version) not in self.proofs:
            raise GateError("fixture_missing_version")
        return dict(self.proofs[(key,version)])
    def read(self,key,version):
        try:
            stream=self.records[(key,version)][0].open("rb")
        except (KeyError,FileNotFoundError):
            raise GateError("fixture_missing_exact_version") from None
        return version,stream
    def root_keys(self):
        return {k for k in self.keys if k.endswith("/COMPLETE.json")}
    def actual_data_refs(self):
        return [r for _,r in self.records.values() if "/data/" in r.key]
    def parsed_record(self,receipt):
        f,_=self.records[(receipt["root"]["key"],receipt["root"]["version"])]
        return json.loads(f.read_text())

class PatternStream(io.RawIOBase):
    """Generated synthetic payload; never allocate whole large fixture."""
    def __init__(self,size,byte=b"Z"):
        super().__init__()
        self.size=size;self.offset=0;self.byte=byte;self.max_read=0
    def read(self,n=-1):
        if n<0 or n>MAX_PART:
            raise AssertionError("unbounded source read")
        self.max_read=max(self.max_read,n)
        n=min(n,self.size-self.offset)
        self.offset+=n
        return self.byte*n

class FixtureSnapshot:
    def __init__(self,contents):
        self.contents=contents
        self.items=[Item(kind,key,version,size) for (kind,key,version,size),_ in contents.items()]
        self.guard_calls=0;self.fail_at=None;self.bad_version=False;self.truncate=False
        h=hashlib.sha256()
        for item in sorted(self.items,key=lambda x:(x.kind,x.key)):
            h.update(canon(item.document())+b"\n")
        self.digest=h.hexdigest()
    def entries(self):
        return iter(self.items)
    def read(self,spec):
        p=self.contents[(spec.kind,spec.key,spec.source_version,spec.size)]
        stream=io.BytesIO(p) if isinstance(p,bytes) else PatternStream(spec.size-(1 if self.truncate else 0))
        return "wrong-version" if self.bad_version else spec.source_version,stream
    def guard(self,digest):
        self.guard_calls+=1
        return digest==self.digest and self.guard_calls!=self.fail_at
    def expected(self):
        out={}
        for item in self.items:
            value=self.contents[(item.kind,item.key,item.source_version,item.size)]
            if isinstance(value,bytes):
                sha=hashlib.sha256(value).hexdigest()
            else:
                h=hashlib.sha256()
                remaining=item.size
                while remaining:
                    n=min(1024*1024,remaining);h.update(b"Z"*n);remaining-=n
                sha=h.hexdigest()
            out[(item.kind,item.key)]=(item.size,sha)
        return out

def fixture_contents(extra=None):
    out={}
    for k in ("native_manifest","backup_key","blob_key","config_capsule","native_chunk"):
        data=("opaque-synthetic-"+k).encode()
        out[(k,"native/"+k,"v1",len(data))]=data
    out[("blob","production/a","v1",8193)]=b"A"*8193
    out[("blob","production/b","v1",4097)]=b"B"*4097
    out[("blob","production/c","v1",3072)]=b"Y"*3072
    if extra:
        out.update(extra)
    return out

class StagingSink:
    """Synthetic disposable staging; commit flag only after full verification."""
    def __init__(self):
        self.finished={};self.committed=False;self.aborted=False;self.active=None
    def begin(self,item):
        assert self.active is None
        self.active=(item["kind"],item["key"]);self.h=hashlib.sha256();self.n=0
    def write(self,b):
        self.h.update(b);self.n+=len(b)
    def finish(self,item):
        assert self.n==item["size"]
        self.finished[self.active]=(self.n,self.h.hexdigest())
        self.active=None
    def commit(self):
        assert self.active is None and not self.aborted
        self.committed=True
    def abort(self):
        self.aborted=True
        self.finished.clear()

class FixturePlainCodec:
    """Manifest-size test ONLY. Never use for a real backup.
    All normal end-to-end fixture checkpoints use real public-key CMS."""
    def seal(self,d): return d
    def open(self,d): return d

class TestSchema2(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.certs=tempfile.TemporaryDirectory(prefix="hmail-cms-synthetic-")
        d=Path(cls.certs.name)
        cls.cert=d/"cert.pem";cls.key=d/"private.pem";cls.pub=d/"public.pem"
        run("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","3",
            "-subj","/CN=SyntheticSchema2","-keyout",str(cls.key),"-out",str(cls.cert))
        run("openssl","pkey","-in",str(cls.key),"-pubout","-out",str(cls.pub))
    @classmethod
    def tearDownClass(cls):
        cls.certs.cleanup()
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="hmail-schema2-synthetic-")
        self.d=Path(self.tmp.name)
        self.store=FakeStore(self.d/"objects")
        self.sealer=CmsSealer(self.cert)
        self.opener=CmsOpener(self.cert,self.key)
        self.i=0
    def tearDown(self):
        self.tmp.cleanup()
    def scratch(self,name):
        self.i+=1;return self.d/f"{self.i}-{name}.sqlite"
    def build(self,spec,**kwargs):
        args=dict(installation=INSTALL,checkpoint=checkpoint(),snapshot=spec,snapshot_digest=spec.digest,
                  store=self.store,sealer=self.sealer,index_path=self.scratch("writer"),
                  mode=MODE,horizon=due(31),part_size=4096,shard_size=2048,image_ids=IMAGES)
        args.update(kwargs)
        return build_checkpoint(**args)
    def verify(self,receipt,**kwargs):
        args=dict(installation=INSTALL,receipt=receipt,store=self.store,opener=self.opener,
                  index_path=self.scratch("reader"))
        args.update(kwargs)
        return verify_checkpoint(**args)
    def test_verified_restore_and_signed_catalog_delta(self):
        first=FixtureSnapshot(fixture_contents())
        receipt,stats=self.build(first)
        self.assertEqual(stats["copied"],len(first.items))
        self.assertEqual(stats["reused"],0)
        root=self.store.parsed_record(receipt)
        self.assertGreater(len(root["shards"]),1)
        for s in root["shards"]:
            path,_=self.store.records[(s["key"],s["version"])]
            # Public marker and shards must not expose logical source identities.
            self.assertNotIn(b"production/a",path.read_bytes())
        sink=StagingSink();cat=self.scratch("catalog")
        r=self.verify(receipt,index_path=cat,sink=sink)
        self.assertEqual(r["status"],"REMOTE_CLOSURE_VERIFIED_PENDING_NATIVE_RESTORE")
        self.assertTrue(sink.committed);self.assertEqual(sink.finished,first.expected())
        sig=self.d/"catalog.sig"
        catalog_sign_verified(cat,receipt,self.key,sig)
        reader=VerifiedCatalog(cat,sig,self.pub,receipt,INSTALL)
        try:
            # Same source version but previously locked only 31 days. Mock the
            # separate custodian extending old locks; deliberately leave one
            # blob part too short. Extension is NOT a writer capability.
            old_b=reader.lookup(dict(kind="blob",key="production/b",source_version="v1",size=4097))
            short={(x["key"],x["version"]) for x in old_b["parts"]}
            for k,p in self.store.proofs.items():
                if k not in short: p["retain_until"]=due(34)
            changed=fixture_contents()
            del changed[("blob","production/a","v1",8193)]
            changed[("blob","production/a","v2",8193)]=b"C"*8193
            second=FixtureSnapshot(changed)
            prior_puts=self.store.actual_data_puts
            rec2,stats2=self.build(second,horizon=due(32),catalog=reader)
            self.assertEqual(stats2["copied"],7) # fresh 5 native/capsules + changed A + short-lock B
            self.assertEqual(stats2["reused"],1) # unchanged immutable C only
            self.assertEqual(self.store.actual_data_puts-prior_puts,10) # five + three + two parts
            sink2=StagingSink();self.verify(rec2,sink=sink2)
            self.assertTrue(sink2.committed);self.assertEqual(sink2.finished,second.expected())
            # Previous root and exact refs remain recoverable, never overwritten.
            again=StagingSink();self.verify(receipt,sink=again)
            self.assertEqual(again.finished,first.expected())
            self.assertEqual(len(self.store.root_keys()),2)
        finally:
            reader.close()
        with cat.open("ab") as f:f.write(b"tamper")
        with self.assertRaisesRegex(GateError,"catalog_signature_invalid"):
            VerifiedCatalog(cat,sig,self.pub,receipt,INSTALL)

    def test_snapshot_change_no_complete_and_pin(self):
        old,_=self.build(FixtureSnapshot(fixture_contents()))
        before=self.store.root_keys()
        bad=FixtureSnapshot(fixture_contents());bad.fail_at=3
        with self.assertRaisesRegex(GateError,"snapshot_changed_before_marker"):
            self.build(bad)
        self.assertEqual(self.store.root_keys(),before)
        bad=FixtureSnapshot(fixture_contents());bad.bad_version=True
        with self.assertRaisesRegex(GateError,"source_exact_version"):
            self.build(bad)
        self.assertEqual(self.store.root_keys(),before)
        with self.assertRaisesRegex(GateError,"unapproved_image_ids"):
            self.build(FixtureSnapshot(fixture_contents()),image_ids={"motor":MOTOR_ID,"webmail":"sha256:"+"0"*64})
        self.assertEqual(self.store.root_keys(),before)
        # Wrong external inventory commitment cannot be legitimized by marker.
        bad=FixtureSnapshot(fixture_contents())
        bad.guard=lambda _:True
        with self.assertRaisesRegex(GateError,"snapshot_changed_or_missing_reference"):
            self.build(bad,snapshot_digest="0"*64)
        self.assertEqual(self.store.root_keys(),before)
        self.verify(old)

    def test_short_new_lock_never_completes(self):
        before=self.store.root_keys()
        self.store.force_short=True
        with self.assertRaisesRegex(GateError,"proof_retention_short"):
            self.build(FixtureSnapshot(fixture_contents()))
        self.assertEqual(self.store.root_keys(),before)
        self.store.force_short=False

    def test_corruption_missing_and_restore_rollback(self):
        receipt,_=self.build(FixtureSnapshot(fixture_contents()))
        root=self.store.parsed_record(receipt)
        payload=next(r for r in self.store.actual_data_refs())
        key=(payload.key,payload.version);file,_=self.store.records[key]
        original=file.read_bytes()
        file.write_bytes(b"X"+original[1:])
        sink=StagingSink()
        with self.assertRaisesRegex(GateError,"remote_ciphertext_hash_mismatch"):
            self.verify(receipt,sink=sink)
        self.assertTrue(sink.aborted);self.assertFalse(sink.committed)
        file.write_bytes(original)
        proof=self.store.proofs[key]
        proof["retain_until"]=due(1)
        with self.assertRaisesRegex(GateError,"proof_retention_short"):
            self.verify(receipt)
        proof["retain_until"]=payload.retain_until
        file.unlink()
        with self.assertRaisesRegex(GateError,"fixture_missing_exact_version"):
            self.verify(receipt)
        file.write_bytes(original)
        # Reorder encrypted shard references (synthetic manifest layer test).
        bad=copy.deepcopy(root);bad["shards"].reverse()
        with self.assertRaisesRegex(GateError,"missing_duplicate_or_reordered_shard"):
            list(read_shards(bad,self.store,self.opener,checkpoint_prefix(INSTALL,receipt["checkpoint"]),MODE,receipt["horizon"]))
        self.verify(receipt)

    def test_large_104151692_byte_opaque_payload_bounded_chunks(self):
        big=104151692
        source=FixtureSnapshot(fixture_contents({("blob","production/huge","v1",big):None}))
        receipt,_=self.build(source,part_size=MAX_PART,shard_size=MAX_SHARD)
        root=self.store.parsed_record(receipt)
        recs=list(read_shards(root,self.store,self.opener,checkpoint_prefix(INSTALL,receipt["checkpoint"]),MODE,receipt["horizon"]))
        huge=next(x for x in recs if x["item"]["key"]=="production/huge")
        self.assertEqual([p["size"] for p in huge["parts"]],[MAX_PART,MAX_PART,MAX_PART,big-3*MAX_PART])
        self.assertLessEqual(self.store.max_write,MAX_PART)
        sink=StagingSink();self.verify(receipt,sink=sink)
        self.assertEqual(sink.finished,source.expected());self.assertTrue(sink.committed)

    def test_logical_manifest_over_64_mib_sharded_root(self):
        # No referenced payloads here: this is manifest scalability stress,
        # separate from real CMS end-to-end tests. Streaming 70k 1KiB rows.
        prefix=checkpoint_prefix(INSTALL,checkpoint())
        codec=FixturePlainCodec()
        writer=ShardWriter(self.store,codec,prefix,MODE,due(31),MAX_SHARD)
        n=70000
        for i in range(n):
            writer.add(dict(i=i,pad="p"*1024))
        refs=writer.finish()
        self.assertGreater(writer.total_plain,64*1024**2)
        root={"shards":refs}
        self.assertLess(len(canon(root)),MAX_ROOT)
        self.assertGreater(len(refs),64)
        self.assertLessEqual(self.store.max_write,MAX_SHARD)
        rows=read_shards(root,self.store,codec,prefix,MODE,due(30))
        for i,r in enumerate(rows):
            self.assertEqual(r["i"],i)
        self.assertEqual(i+1,n)
        print("Synthetic stress logical manifest bytes=",writer.total_plain,"shards=",len(refs),
              "root reference bytes=",len(canon(root)),flush=True)

if __name__=="__main__":
    unittest.main(verbosity=2)
