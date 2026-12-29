#!/usr/bin/env python3
"""Schema 2 prototype: chunked opaque bytes and encrypted sharded manifests.

NO production CLI or B2 integration. The caller must supply an isolated, verified
snapshot, scoped immutable-store adapter, and separately custodied CMS codecs.
A source and lock adapter must prove exact versions, never unversioned latest.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
import hashlib
import json
import os
import stat
from pathlib import Path, PurePosixPath
import re
import sqlite3
import subprocess
from typing import BinaryIO, Iterable, Protocol
import uuid

MOTOR_ID = "sha256:00e545de8dc8a518a3985a3f4b2217ebfef74e2778de5e6c0a29aadb44ea1aae"
WEB_ID = "sha256:1d9ade3269726f0130c21a292f14f940daf8076a77224377809afeb9781c799f"
KINDS = frozenset(("blob", "native_chunk", "native_manifest", "backup_key",
                   "blob_key", "config_capsule"))
REQUIRED_ONE = ("native_manifest", "backup_key", "blob_key", "config_capsule")
MAX_PART = 32 * 1024**2
MAX_SHARD = 1024**2
MAX_SEALED = MAX_SHARD + 16384
MAX_ROOT = 1024**2
MAX_SHARDS = 4096
MAX_LOGICAL = 5 * 1024**3
MAX_PARTS = 512
MAX_RECORDS = 1_000_000   # Prototype bound; not a live policy change.
MAX_LINE = 256 * 1024
HEX = re.compile(r"[0-9a-f]{64}")
SAFE_ID = re.compile(r"[A-Za-z0-9_-]{8,64}")
CHECKPOINT = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{32}")

class GateError(RuntimeError):
    pass

def need(condition, code):
    if not condition:
        raise GateError(code)

def utc(value):
    need(isinstance(value, str), "retention_timestamp")
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, OverflowError):
        raise GateError("retention_timestamp") from None
    need(t.tzinfo is not None and t.utcoffset() == timedelta(0), "retention_utc")
    return t

def iso(t):
    return t.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

def canon(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")

def exact_fields(value, names, code):
    need(isinstance(value, dict) and set(value) == set(names), code)

def strict_json(raw):
    def no_dupes(pairs):
        d = {}
        for k, v in pairs:
            need(k not in d, "duplicate_json_field")
            d[k] = v
        return d
    try:
        return json.loads(raw, object_pairs_hook=no_dupes,
                          parse_constant=lambda _: (_ for _ in ()).throw(GateError("json_constant")))
    except (ValueError, UnicodeError, RecursionError):
        raise GateError("invalid_json") from None

def scope(installation):
    need(isinstance(installation, str) and SAFE_ID.fullmatch(installation), "installation_scope")
    return "checkpoints/" + installation + "/"

def checkpoint_prefix(installation, checkpoint):
    need(isinstance(checkpoint, str) and CHECKPOINT.fullmatch(checkpoint), "checkpoint_id")
    return scope(installation) + checkpoint + "/"

def validate_retention(ckpt,mode,horizon):
    need(mode in ("COMPLIANCE","GOVERNANCE"),"retention_mode")
    need(isinstance(ckpt,str) and CHECKPOINT.fullmatch(ckpt),"checkpoint_id")
    try:
        start=datetime.strptime(ckpt.split("-")[0],"%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    except (ValueError,OverflowError):
        raise GateError("checkpoint_time") from None
    need(utc(horizon)>=start+timedelta(days=30),"retention_horizon")

def safe_path(value):
    return (isinstance(value, str) and 0 < len(value) <= 2048 and
            not value.startswith("/") and "\\" not in value and
            not any(ord(c) < 32 or ord(c) == 127 for c in value) and
            all(p not in ("", ".", "..") for p in value.split("/")))

def opaque_version(value):
    return (isinstance(value, str) and 0 < len(value) <= 256 and
            value not in ("null", "latest") and all(32 < ord(c) < 127 for c in value))

def check_digest(value):
    return isinstance(value, str) and HEX.fullmatch(value) is not None

def digest_bytes(data):
    return hashlib.sha256(data).hexdigest()

def read_bounded(stream, count):
    need(type(count) is int and 0 <= count <= MAX_PART, "bounded_read_limit")
    out = bytearray()
    while len(out) < count:
        block = stream.read(count-len(out))
        need(isinstance(block, bytes) and len(block) <= count-len(out), "invalid_stream_read")
        if not block:
            break
        out.extend(block)
    return bytes(out)

def read_exact_bytes(stream, expected, limit):
    need(0 < expected <= limit <= MAX_PART, "object_limit")
    data = read_bounded(stream, expected)
    need(len(data) == expected and stream.read(1) == b"", "object_size")
    return data

@dataclass(frozen=True)
class Item:
    kind: str
    key: str
    source_version: str
    size: int

    def document(self):
        d = {"kind": self.kind, "key": self.key, "source_version": self.source_version,
             "size": self.size}
        validate_item(d)
        return d

def validate_item(d):
    exact_fields(d, ("kind","key","source_version","size"), "item_fields")
    need(isinstance(d["kind"],str) and d["kind"] in KINDS and safe_path(d["key"]) and opaque_version(d["source_version"])
         and type(d["size"]) is int and 0 < d["size"] <= MAX_LOGICAL, "item_invalid")
    if d["kind"] == "blob":
        need(d["key"].startswith("production/"), "blob_scope")

@dataclass(frozen=True)
class Ref:
    key: str
    version: str
    size: int
    sha256: str
    mode: str
    retain_until: str

    def document(self):
        return dict(key=self.key,version=self.version,size=self.size,sha256=self.sha256,
                    mode=self.mode,retain_until=self.retain_until)

    @classmethod
    def parse(cls, d, prefix, mode, horizon, limit):
        exact_fields(d, ("key","version","size","sha256","mode","retain_until"), "ref_fields")
        need(safe_path(d["key"]) and d["key"].startswith(prefix), "ref_scope")
        need(opaque_version(d["version"]) and type(d["size"]) is int
             and 0 < d["size"] <= limit and check_digest(d["sha256"]), "ref_invalid")
        need(mode in ("COMPLIANCE","GOVERNANCE") and d["mode"] == mode and
             utc(d["retain_until"]) >= utc(horizon), "ref_retention")
        return cls(**d)

class Store(Protocol):
    """Writer and reader roles are separate in production; prototype uses a
    fake store. put_lock must use a unique key and return exact VersionId.
    prove must return actual pinned key/version/size/lock, never assume lock.
    read must request exact version and return (observed version, stream).
    """
    def put_lock(self, key: str, data: bytes, sha256: str, mode: str, horizon: str) -> Ref: ...
    def prove(self, key: str, version: str) -> dict: ...
    def read(self, key: str, version: str) -> tuple[str,BinaryIO]: ...

class Snapshot(Protocol):
    """Production adapter MUST prove authoritative snapshot-to-blob closure.
    Entries and exact versions are from that snapshot, not independent live
    queries. guard is a pinned snapshot/delta/availability proof, fail closed.
    Native/chave/config input bytes must already be encrypted/capsulated.
    """
    def entries(self) -> Iterable[Item]: ...
    def read(self, item: Item) -> tuple[str,BinaryIO]: ...
    def guard(self, snapshot_digest: str) -> bool: ...

class Sealer(Protocol):
    def seal(self, data: bytes) -> bytes: ...
class Opener(Protocol):
    def open(self, data: bytes) -> bytes: ...

class CmsSealer:
    """Public recipient certificate only; deployment must independently pin
    its fingerprint and verify lifetime, like schema1's existing gate."""
    def __init__(self, cert: Path):
        self.cert = cert
    def seal(self, data):
        p = subprocess.run(["openssl","cms","-encrypt","-binary","-aes-256-gcm",
                            "-outform","DER","-recip",str(self.cert)],
                           input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=60)
        need(p.returncode == 0 and 0 < len(p.stdout) <= MAX_SEALED, "cms_seal")
        return p.stdout

class CmsOpener:
    """Separate recovery host only. Never instantiate on production writer."""
    def __init__(self, cert: Path, key: Path):
        self.cert, self.key = cert, key
    def open(self, data):
        p = subprocess.run(["openssl","cms","-decrypt","-binary","-inform","DER",
                            "-recip",str(self.cert),"-inkey",str(self.key)],
                           input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=60)
        need(p.returncode == 0 and 0 < len(p.stdout) <= MAX_SHARD, "cms_open")
        return p.stdout

def proof_exact(store, ref, mode, horizon):
    p = store.prove(ref.key,ref.version)
    exact_fields(p, ("key","version","size","mode","retain_until"), "proof_fields")
    need(p["key"] == ref.key and p["version"] == ref.version and p["size"] == ref.size,
         "proof_exact_version_size")
    need(p["mode"] == mode and utc(p["retain_until"]) >= utc(horizon)
         and utc(p["retain_until"]) > datetime.now(timezone.utc), "proof_retention_short")
    return True

def put_checked(store, key, data, prefix, mode, horizon, limit):
    need(0 < len(data) <= limit, "put_object_limit")
    sha = digest_bytes(data)
    r = store.put_lock(key,data,sha,mode,horizon)
    ref = Ref.parse(r.document(),prefix,mode,horizon,limit)
    need(ref.key == key and ref.size == len(data) and ref.sha256 == sha,"put_receipt_mismatch")
    proof_exact(store,ref,mode,horizon)
    return ref

def get_checked(store, ref, mode, horizon, limit):
    proof_exact(store,ref,mode,horizon)
    version,stream = store.read(ref.key,ref.version)
    with closing(stream):
        need(version == ref.version, "read_exact_version")
        data = read_exact_bytes(stream,ref.size,limit)
    need(digest_bytes(data) == ref.sha256, "remote_ciphertext_hash_mismatch")
    return data

class Index:
    """Disk-backed iteration and duplicate detection; no request batching
    containing all rows in Python RAM. Scratch file must be root-private."""
    def __init__(self, path: Path):
        need(not path.exists(), "index_must_be_new")
        parent=path.parent.lstat()
        need(stat.S_ISDIR(parent.st_mode) and parent.st_uid==os.getuid() and
             parent.st_mode&0o077==0,"index_private_scratch_required")
        fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_WRONLY,0o600)
        os.close(fd)
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA page_size=4096")
        self.db.execute("PRAGMA cache_size=-8192")
        self.db.execute("PRAGMA temp_store=FILE")
        self.db.execute("CREATE TABLE entries(kind TEXT,key TEXT,src TEXT,size INTEGER, record BLOB, PRIMARY KEY(kind,key))")
        self.db.execute("CREATE TABLE refs(key TEXT,version TEXT, PRIMARY KEY(key,version))")
        self.db.execute("CREATE TABLE meta(k TEXT PRIMARY KEY,v BLOB)")
        self.count = 0

    def add(self, item, record=None):
        validate_item(item)
        need(self.count < MAX_RECORDS, "record_limit")
        try:
            self.db.execute("INSERT INTO entries VALUES(?,?,?,?,?)",
                            (item["kind"],item["key"],item["source_version"],item["size"],
                             canon(record) if record is not None else None))
            self.count += 1
        except sqlite3.IntegrityError:
            raise GateError("duplicate_logical_item") from None

    def add_ref(self, ref):
        try:
            self.db.execute("INSERT INTO refs VALUES(?,?)",(ref.key,ref.version))
        except sqlite3.IntegrityError:
            raise GateError("duplicate_physical_reference") from None

    def inventory(self):
        digest = hashlib.sha256()
        for kind,key,src,size in self.db.execute("SELECT kind,key,src,size FROM entries ORDER BY kind,key"):
            digest.update(canon(dict(kind=kind,key=key,source_version=src,size=size))+b"\n")
        counts = dict(self.db.execute("SELECT kind,count(*) FROM entries GROUP BY kind"))
        for kind in REQUIRED_ONE:
            need(counts.get(kind)==1,"required_native_metadata_missing_or_duplicate")
        need(counts.get("native_chunk",0)>0,"native_chunk_missing")
        return digest.hexdigest(), counts

    def close(self):
        self.db.commit()
        self.db.close()

def set_verified_metadata(index, receipt):
    index.db.execute("INSERT INTO meta VALUES(?,?)",("verified_receipt",canon(receipt)))
    index.db.commit()

def item_identity(item):
    # Exact source version and declared size; don't coerce numeric/string types.
    return (item["kind"],item["key"],item["source_version"],item["size"])

def catalog_sign_verified(catalog_path, receipt, private_key, signature_path):
    """Recovery operator only, after independent whole-verification. Private
    signing key NEVER present on writer. No blind signing of arbitrary DB."""
    with closing(sqlite3.connect(f"file:{catalog_path}?mode=ro&immutable=1",uri=True)) as db:
        row=db.execute("SELECT v FROM meta WHERE k='verified_receipt'").fetchone()
        need(row is not None and strict_json(row[0]) == receipt,"catalog_receipt_mismatch")
    need(not signature_path.exists(),"catalog_signature_exists")
    r=subprocess.run(["openssl","dgst","-sha256","-sign",str(private_key),
                      "-out",str(signature_path),str(catalog_path)],
                     stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=60)
    need(r.returncode==0 and signature_path.is_file(),"catalog_signature_failed")

class VerifiedCatalog:
    """Open independently signed catalog only. Keep verified file in private,
    immutable custody during use; production TOCTOU/file-owner gate still due."""
    def __init__(self,path,signature,public_key,expected_receipt,installation):
        validate_receipt(expected_receipt,installation)
        p=subprocess.run(["openssl","dgst","-sha256","-verify",str(public_key),
                          "-signature",str(signature),str(path)],
                         stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=60)
        need(p.returncode==0,"catalog_signature_invalid")
        self.db=sqlite3.connect(f"file:{path}?mode=ro&immutable=1",uri=True)
        row=self.db.execute("SELECT v FROM meta WHERE k='verified_receipt'").fetchone()
        need(row is not None and strict_json(row[0]) == expected_receipt,"catalog_receipt_mismatch")
        self.installation=installation

    def lookup(self,item):
        row=self.db.execute("SELECT record FROM entries WHERE kind=? AND key=? AND src=? AND size=?",
                            item_identity(item)).fetchone()
        return strict_json(row[0]) if row and row[0] else None

    def close(self):
        self.db.close()

def validate_record(record, item, prefix, mode, horizon, part_size):
    exact_fields(record,("item","sha256","parts"),"record_fields")
    need(record["item"]==item and check_digest(record["sha256"]),"record_identity")
    parts=record["parts"]
    count=(item["size"] + part_size-1)//part_size
    need(0<count<=MAX_PARTS and isinstance(parts,list) and len(parts)==count,"missing_or_extra_part")
    refs=[]
    for i,d in enumerate(parts):
        ref=Ref.parse(d,prefix,mode,horizon,part_size)
        need(ref.size==min(part_size,item["size"]-i*part_size),"part_size_or_order")
        refs.append(ref)
    return refs

def reuse_from_catalog(item,catalog,store,prefix,mode,horizon,part_size):
    """Only a signed catalog and exact source-version match may supply bytes.
    Without retention proof for *new* horizon, copy anew; never claim reuse."""
    # First version deliberately deduplicates only remote immutable blobs.
    # Native checkpoint chunks/manifests/key/config capsules are freshly
    # copied for every checkpoint, independent of caller source IDs.
    if catalog is None or item["kind"]!="blob":
        return None
    old=catalog.lookup(item)
    if old is None:
        return None
    try:
        # The prior signed checkpoint may have a shorter original horizon.
        # Accept only the same pinned object/version/hash and independently
        # re-prove *actual* lock for today's horizon. No extension on writer.
        parts=old.get("parts")
        need(isinstance(parts,list) and 0<len(parts)<=MAX_PARTS,"catalog_parts")
        fresh=[]
        for d in parts:
            need(isinstance(d,dict) and isinstance(d.get("retain_until"),str),"catalog_ref")
            ref=Ref.parse(d,prefix,mode,d["retain_until"],part_size)
            proof_exact(store,ref,mode,horizon)
            p=store.prove(ref.key,ref.version)
            updated=ref.document()
            updated["retain_until"]=p["retain_until"]
            fresh.append(updated)
        record=dict(item=old.get("item"),sha256=old.get("sha256"),parts=fresh)
        validate_record(record,item,prefix,mode,horizon,part_size)
    except GateError:
        return None
    return record

def copy_item(spec,item,source,store,prefix,seq,mode,horizon,part_size):
    need((item["size"]+part_size-1)//part_size<=MAX_PARTS,"source_part_count_limit")
    observed,stream=source.read(spec)
    with closing(stream):
        need(observed==item["source_version"],"source_exact_version")
        remain=item["size"]; sha=hashlib.sha256(); parts=[]
        while remain:
            n=min(remain,part_size)
            data=read_bounded(stream,n)
            need(len(data)==n,"source_truncated")
            sha.update(data)
            key=prefix+f"data/{seq:08d}/{len(parts):05d}.part"
            r=put_checked(store,key,data,prefix,mode,horizon,part_size)
            parts.append(r.document())
            remain-=n
        need(stream.read(1)==b"","source_size_changed")
    return dict(item=item,sha256=sha.hexdigest(),parts=parts)

class ShardWriter:
    """Only bounded shard bytes in RAM; metadata in each shard sealed.
    Root references encrypted shards, not every blob/part."""
    def __init__(self,store,sealer,prefix,mode,horizon,limit=MAX_SHARD):
        need(1024 <= limit <= MAX_SHARD,"shard_limit")
        self.store,self.sealer,self.prefix=store,sealer,prefix
        self.mode,self.horizon,self.limit=mode,horizon,limit
        self.buf=bytearray();self.refs=[];self.count=0;self.total_plain=0
    def add(self,record):
        line=canon(record)+b"\n"
        need(len(line)<=min(MAX_LINE,self.limit),"manifest_line_limit")
        if len(self.buf)+len(line)>self.limit:
            self.flush()
        self.buf.extend(line)
        self.count+=1;self.total_plain+=len(line)
    def flush(self):
        if not self.buf:
            return
        need(len(self.refs)<MAX_SHARDS,"too_many_shards")
        ciphertext=self.sealer.seal(bytes(self.buf))
        need(isinstance(ciphertext,bytes) and 0 < len(ciphertext) <= MAX_SEALED,"sealed_shard_limit")
        key=self.prefix+f"manifest/{len(self.refs):06d}.cms"
        self.refs.append(put_checked(self.store,key,ciphertext,self.prefix,self.mode,
                                     self.horizon,MAX_SEALED).document())
        self.buf.clear()
    def finish(self):
        self.flush()
        need(self.refs,"empty_manifest")
        return self.refs

def read_shards(root,store,opener,prefix,mode,horizon):
    shards=root["shards"]
    need(isinstance(shards,list) and 0 < len(shards)<=MAX_SHARDS,"shard_refs")
    for i,d in enumerate(shards):
        r=Ref.parse(d,prefix,mode,horizon,MAX_SEALED)
        need(r.key==prefix+f"manifest/{i:06d}.cms","missing_duplicate_or_reordered_shard")
        data=get_checked(store,r,mode,horizon,MAX_SEALED)
        plain=opener.open(data)
        need(isinstance(plain,bytes) and 0 < len(plain)<=MAX_SHARD and plain.endswith(b"\n"),"shard_plaintext_limit")
        # split on newline is bounded by 1MiB; metadata is not exposed in logs.
        for line in plain[:-1].split(b"\n"):
            need(0 < len(line) <= MAX_LINE,"manifest_line_limit")
            yield strict_json(line)

def validate_receipt(receipt,installation):
    exact_fields(receipt,("schema","installation","checkpoint","snapshot_sha256","root","mode","horizon"),"receipt_fields")
    need(receipt["schema"]==2 and receipt["installation"]==installation and check_digest(receipt["snapshot_sha256"]),"receipt_identity")
    prefix=checkpoint_prefix(installation,receipt["checkpoint"])
    validate_retention(receipt["checkpoint"],receipt["mode"],receipt["horizon"])
    r=Ref.parse(receipt["root"],prefix,receipt["mode"],receipt["horizon"],MAX_ROOT)
    need(r.key==prefix+"COMPLETE.json","wrong_root_marker")
    return prefix,r

def build_checkpoint(*,installation,checkpoint,snapshot,snapshot_digest,store,sealer,
                     index_path,mode,horizon,part_size=MAX_PART,shard_size=MAX_SHARD,catalog=None,
                     image_ids=None,resume_journal=None):
    """Caller is responsible for source consistency proof; default impossible.
    Failure may leave immutable orphan objects; never overwrite/delete them."""
    need(image_ids=={"motor":MOTOR_ID,"webmail":WEB_ID},"unapproved_image_ids")
    need(type(part_size) is int and 1024<=part_size<=MAX_PART,"part_size")
    need(check_digest(snapshot_digest) and snapshot.guard(snapshot_digest) is True,"snapshot_guard")
    validate_retention(checkpoint,mode,horizon)
    need(utc(horizon)>=datetime.now(timezone.utc)+timedelta(days=30),"retention_horizon")
    need(catalog is None or catalog.installation==installation,"catalog_scope")
    prefix=checkpoint_prefix(installation,checkpoint); installation_scope=scope(installation)
    if resume_journal is not None:
        resume_journal.begin(installation,checkpoint,snapshot_digest,mode,horizon,part_size,image_ids)
    idx=Index(index_path); writer=ShardWriter(store,sealer,prefix,mode,horizon,shard_size)
    copied=reused=resumed=0
    try:
        for spec in snapshot.entries():
            item=spec.document()
            idx.add(item)
            record=None
            if resume_journal is not None:
                record=resume_journal.lookup(item)
                if record is not None:
                    try:
                        for ref in validate_record(record,item,installation_scope,mode,horizon,part_size):
                            proof_exact(store,ref,mode,horizon)
                    except GateError:
                        record=None
                    else:
                        resumed+=1
            if record is None:
                record=reuse_from_catalog(item,catalog,store,installation_scope,mode,horizon,part_size)
                if record is None:
                    record=copy_item(spec,item,snapshot,store,prefix,idx.count,mode,horizon,part_size)
                    copied+=1
                else:
                    reused+=1
            for ref in validate_record(record,item,installation_scope,mode,horizon,part_size):
                idx.add_ref(ref)
            if resume_journal is not None:
                resume_journal.save(record)
            writer.add(record)
        digest,counts=idx.inventory()
        need(digest==snapshot_digest and snapshot.guard(snapshot_digest) is True,"snapshot_changed_or_missing_reference")
        shards=writer.finish()
        root={"schema":2,"installation":installation,"checkpoint":checkpoint,
              "status":"UPLOADED_UNVERIFIED","snapshot_sha256":snapshot_digest,
              "image_ids":image_ids,"mode":mode,"horizon":horizon,"part_size":part_size,
              "record_count":idx.count,"counts":counts,"shards":shards}
        raw=canon(root);need(len(raw)<=MAX_ROOT,"root_marker_limit")
        need(snapshot.guard(snapshot_digest) is True,"snapshot_changed_before_marker")
        if resume_journal is not None:
            resume_journal.marker_prepare(checkpoint,prefix+"COMPLETE.json",digest_bytes(raw))
        ref=put_checked(store,prefix+"COMPLETE.json",raw,prefix,mode,horizon,MAX_ROOT)
        receipt=dict(schema=2,installation=installation,checkpoint=checkpoint,
                     snapshot_sha256=snapshot_digest,root=ref.document(),mode=mode,horizon=horizon)
        if resume_journal is not None:
            resume_journal.mark_committed(receipt)
        return receipt,dict(copied=copied,reused=reused,resumed=resumed,manifest_plain_bytes=writer.total_plain)
    finally:
        idx.close()

class RestoreSink(Protocol):
    """Writes isolated staging only. commit may publish *staging completion*,
    never activate production or change MX. abort must not destroy originals."""
    def begin(self,item): ...
    def write(self,data): ...
    def finish(self,item): ...
    def commit(self): ...
    def abort(self): ...

def verify_checkpoint(*,installation,receipt,store,opener,index_path,sink=None):
    """Independent reader. Every part and shard: exact version, SHA, lock.
    No trust in marker status, reused catalog or ETag. Returns verified only
    after complete inventory/required native metadata coverage and byte checks.
    A separate actual Stalwart native recovery is still required."""
    prefix,root_ref=validate_receipt(receipt,installation)
    mode,horizon=receipt["mode"],receipt["horizon"]
    raw=get_checked(store,root_ref,mode,horizon,MAX_ROOT)
    root=strict_json(raw)
    exact_fields(root,("schema","installation","checkpoint","status","snapshot_sha256",
                       "image_ids","mode","horizon","part_size","record_count","counts","shards"),"root_fields")
    need(root["schema"]==2 and root["installation"]==installation and root["checkpoint"]==receipt["checkpoint"]
         and root["status"]=="UPLOADED_UNVERIFIED" and root["snapshot_sha256"]==receipt["snapshot_sha256"]
         and root["mode"]==mode and root["horizon"]==horizon,"root_receipt_mismatch")
    need(root["image_ids"]=={"motor":MOTOR_ID,"webmail":WEB_ID},"unapproved_checkpoint_image_ids")
    part_size=root["part_size"]
    need(type(part_size) is int and 1024<=part_size<=MAX_PART and
         type(root["record_count"]) is int and 0<root["record_count"]<=MAX_RECORDS,"root_count_or_part_size")
    idx=Index(index_path)
    try:
        for rec in read_shards(root,store,opener,prefix,mode,horizon):
            need(isinstance(rec,dict),"record_fields")
            item=rec.get("item");validate_item(item)
            refs=validate_record(rec,item,scope(installation),mode,horizon,part_size)
            idx.add(item,rec)
            sha=hashlib.sha256()
            if sink is not None:
                sink.begin(item)
            for ref in refs:
                idx.add_ref(ref)
                data=get_checked(store,ref,mode,horizon,part_size)
                sha.update(data)
                if sink is not None:
                    sink.write(data)
            need(sha.hexdigest()==rec["sha256"],"whole_object_hash")
            if sink is not None:
                sink.finish(item)
        digest,counts=idx.inventory()
        need(idx.count==root["record_count"] and counts==root["counts"] and
             digest==receipt["snapshot_sha256"],"restore_inventory_incomplete")
        if sink is not None:
            sink.commit()
        set_verified_metadata(idx,receipt)
        return {"status":"REMOTE_CLOSURE_VERIFIED_PENDING_NATIVE_RESTORE","records":idx.count,
                "snapshot_sha256":digest}
    except Exception:
        if sink is not None:
            sink.abort()
        raise
    finally:
        idx.close()
