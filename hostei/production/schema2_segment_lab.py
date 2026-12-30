"""Synthetic segmented schema2 experiment. NO network, CLI or deploy integration.

Uses existing schema2 copy/manifest/verification primitives. A real deployment
needs independent verifier process/key custody and persistent snapshot/version
protection; the local fake reader, HMAC and virtual pacing are not those proofs.
"""
import hashlib
import fcntl
import hmac
import json
import math
import os
from pathlib import Path
import sqlite3
from datetime import datetime, timezone, timedelta

from backup_schema2_prototype import (
    GateError, Item, Ref, Index, ShardWriter, MAX_PART, MAX_SHARD, MAX_ROOT,
    MAX_RECORDS, canon, strict_json, check_digest, checkpoint_prefix, scope,
    copy_item, validate_record, validate_retention, get_checked, put_checked,
    digest_bytes, need, utc
)
from schema2_resume_journal import durable_new, private_parent, private_regular

MOTOR="sha256:00e545de8dc8a518a3985a3f4b2217ebfef74e2778de5e6c0a29aadb44ea1aae"
WEB="sha256:eb2aea6e671888691f9f9f342cd1b82f66ccb67e75c6730c55c2bbb0e34be860"
IMAGES={"motor":MOTOR,"webmail":WEB}
CAP=600
MAX_WINDOW_BYTES=2*1024**3

class Window:
    """Deterministic serial wire simulation, not real throughput or sleep."""
    def __init__(self,health,latency=.1,rate=8*1024**2,cap=CAP):
        need(0<latency<=10 and rate>0 and 0<cap<=CAP,"window_limits")
        self.health,self.latency,self.rate,self.cap=health,latency,rate,cap
        self.elapsed=0.;self.calls=0;self.bytes=0;self.ledger=None
    def can(self,calls,n):
        return self.health() and self.elapsed+calls*self.latency+n/self.rate<=self.cap and self.bytes+n<=MAX_WINDOW_BYTES and (self.ledger is None or self.ledger.budget_can(calls,n))
    def tick(self,n=0,kind="meta"):
        need(self.can(1,n),"window_pressure_or_deadline")
        if self.ledger is not None:self.ledger.reserve(n,kind)
        self.elapsed+=self.latency+n/self.rate;self.calls+=1;self.bytes+=n

class IntentStore:
    """Writer interface; exact-version discovery/read belongs to test reader.
    Intent precedes each PUT. Existing intent is validation-only: never PUT.
    Ambiguous COMPLETE always holds for separate operator reconciliation.
    """
    def __init__(self,store,reader,folder,key,window,mode,horizon):
        self.store,self.reader,self.folder,self.key,self.w=store,reader,folder,key,window
        self.mode,self.horizon=mode,horizon
    def mac(self,obj):
        return hmac.new(self.key,canon(obj),hashlib.sha256).hexdigest()
    def put_lock(self,key,data,sha,mode,horizon):
        need(mode==self.mode and horizon==self.horizon and digest_bytes(data)==sha,"intent_binding")
        doc={"key":key,"size":len(data),"sha256":sha,"mode":mode,"horizon":horizon}
        payload=canon(dict(doc=doc,mac=self.mac(doc)))
        p=self.folder/(hashlib.sha256(key.encode()).hexdigest()+".intent")
        try:
            durable_new(p,payload)
        except FileExistsError:
            need(private_regular(p).read_bytes()==payload,"immutable_intent_mismatch")
            need(not key.endswith("/COMPLETE.json"),"marker_reconcile_required")
            self.w.tick()
            matches=self.reader.discover(key)
            need(len(matches)==1,"ambiguous_or_missing_exact_version")
            r=Ref.parse(matches[0].document(),key.rsplit("/",1)[0]+"/",mode,horizon,MAX_PART)
            need(r.key==key and r.sha256==sha and r.size==len(data),"ambiguous_receipt_mismatch")
            get_checked(self,r,mode,horizon,MAX_PART) # separate proof and bytes
            self.w.tick()
            after=self.reader.discover(key)
            need(len(after)==1 and after[0].document()==r.document(),"exact_version_changed_during_reconciliation")
            return r
        self.w.tick(len(data),"put")
        return self.store.put_lock(key,data,sha,mode,horizon)
    def prove(self,k,v):
        self.w.tick()
        return self.reader.prove(k,v)
    def read(self,k,v):
        # Fake reader knows exact physical size; real adapter must derive it
        # from an authenticated receipt, not latest metadata.
        n=self.reader.size(k,v)
        self.w.tick(n,"read")
        return self.reader.read(k,v)

class FrozenLedger:
    """SQLite root-private, immutable binding and HMAC each record.
    Intent files survive rollback. There is no production key generation.
    """
    def __init__(self,path,binding,writer_key,reader_key,snapshot,create=False):
        self.path=Path(path);private_parent(self.path)
        self.binding,self.writer_key,self.reader_key=binding,writer_key,reader_key
        for k in ("max_network_bytes","max_put_bytes","max_requests"):
            need(type(binding[k]) is int and binding[k]>0,"global_budget_required")
        self.lock=os.fdopen(os.open(self.path.with_suffix(".lock"),os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600),"a+b")
        try:fcntl.flock(self.lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:self.lock.close();raise GateError("segment_concurrent_window") from None
        self.intents=self.path.parent/"intents"
        if create:
            self.intents.mkdir(mode=0o700)
            durable_new(self.path,b"")
            durable_new(self.path.parent/"binding",self.signed(binding,writer_key))
        need(private_regular(self.path.parent/"binding").read_bytes()==self.signed(binding,writer_key),"frozen_binding")
        private_regular(self.path)
        self.db=sqlite3.connect(self.path)
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("PRAGMA journal_mode=DELETE")
        self.db.execute("PRAGMA cache_size=-4096")
        self.db.execute("PRAGMA temp_store=FILE")
        if create:
            self.db.execute("CREATE TABLE items (seq INTEGER PRIMARY KEY, body BLOB NOT NULL, record BLOB, writer BLOB, reader BLOB)")
            self.db.execute("CREATE TABLE budget (id INTEGER PRIMARY KEY, body BLOB NOT NULL, auth BLOB NOT NULL)")
            initial={"network":0,"put":0,"requests":0}
            self.db.execute("INSERT INTO budget VALUES(1,?,?)",(canon(initial),self.signed(initial,writer_key)))
            h=hashlib.sha256()
            prior=None;n=0
            for spec in snapshot.entries(): # must be canonical sorted, streamed
                item=spec.document(); identity=(item["kind"],item["key"])
                need(prior is None or prior<identity,"frozen_order_or_duplicate")
                prior=identity;n+=1;need(n<=MAX_RECORDS,"record_limit")
                raw=canon(item);h.update(raw+b"\n")
                self.db.execute("INSERT INTO items(seq,body) VALUES(?,?)",(n,raw))
            need(h.hexdigest()==binding["snapshot_sha256"] and n>0,"frozen_snapshot_mismatch")
            self.db.commit()
        self.validate();self.budget()
    def signed(self,doc,key):
        return hmac.new(key,canon(dict(binding=self.binding,doc=doc)),hashlib.sha256).digest()
    def validate(self):
        h=hashlib.sha256();prior=None;n=0
        for seq,raw,record,wa,ra in self.db.execute("SELECT * FROM items ORDER BY seq"):
            item=strict_json(raw);h.update(raw+b"\n");n+=1
            ident=(item["kind"],item["key"])
            need(seq==n and (prior is None or prior<ident),"frozen_plan_order")
            prior=ident
            if record is not None:
                rec=strict_json(record);need(rec["item"]==item,"frozen_record_item")
                doc=dict(seq=seq,record=rec)
                need(wa is not None and hmac.compare_digest(wa,self.signed(doc,self.writer_key)),"frozen_writer_auth")
                if ra is not None:
                    need(hmac.compare_digest(ra,self.signed(doc,self.reader_key)),"frozen_reader_auth")
            else: need(wa is None and ra is None,"frozen_record_missing")
        need(h.hexdigest()==self.binding["snapshot_sha256"],"frozen_plan_digest")
        return n
    def save(self,seq,rec):
        doc=dict(seq=seq,record=rec)
        with self.db:
            c=self.db.execute("UPDATE items SET record=?,writer=? WHERE seq=? AND record IS NULL",(canon(rec),self.signed(doc,self.writer_key),seq))
            need(c.rowcount==1,"record_overwrite")
    def verified(self,seq,rec):
        doc=dict(seq=seq,record=rec)
        with self.db:
            c=self.db.execute("UPDATE items SET reader=? WHERE seq=? AND record=? AND reader IS NULL",(self.signed(doc,self.reader_key),seq,canon(rec)))
            need(c.rowcount==1,"reader_overwrite")
    def budget(self):
        raw,mac=self.db.execute("SELECT body,auth FROM budget WHERE id=1").fetchone()
        d=strict_json(raw);need(hmac.compare_digest(mac,self.signed(d,self.writer_key)),"budget_auth")
        return d
    def budget_can(self,calls,n):
        d=self.budget();return d["network"]+n<=self.binding["max_network_bytes"] and d["requests"]+calls<=self.binding["max_requests"]
    def reserve(self,n,kind):
        d=self.budget();d["network"]+=n;d["requests"]+=1
        if kind=="put":d["put"]+=n
        need(d["network"]<=self.binding["max_network_bytes"] and d["put"]<=self.binding["max_put_bytes"] and d["requests"]<=self.binding["max_requests"],"global_cost_budget")
        with self.db:self.db.execute("UPDATE budget SET body=?,auth=? WHERE id=1",(canon(d),self.signed(d,self.writer_key)))
    def close(self): self.db.close();self.lock.close()

class Segments:
    def __init__(self,ledger,snapshot,store,reader,seal,open_,part=MAX_PART):
        self.l,self.source,self.store,self.reader,self.seal,self.open=ledger,snapshot,store,reader,seal,open_
        self.b=ledger.binding;self.part=part
        need(self.b["image_ids"]==IMAGES and 1024<=part<=MAX_PART and self.b["part_size"]==part,"segment_image_or_part")
        self.prefix=checkpoint_prefix(self.b["installation"],self.b["checkpoint"])
        self.mode,self.h=self.b["mode"],self.b["horizon"]
        validate_retention(self.b["checkpoint"],self.mode,self.h)
        self.guard()
    def guard(self):
        need(self.source.guard(self.b["snapshot_sha256"]) is True,"snapshot_changed")
        need(utc(self.h)>=datetime.now(timezone.utc)+timedelta(days=30),"retention_horizon")
    def lift(self,w):
        w.ledger=self.l
        return IntentStore(self.store,self.reader,self.l.intents,self.l.writer_key,w,self.mode,self.h)
    def copy_window(self,w):
        self.guard();self.l.validate()
        io=self.lift(w);n=0
        # SQLite cursor streaming; one item admitted only if worst-case
        # recovery of every part fits remainder. Never start next item when unhealthy.
        for seq,raw in self.l.db.execute("SELECT seq,body FROM items WHERE record IS NULL ORDER BY seq"):
            d=strict_json(raw);spec=Item(**d);parts=math.ceil(spec.size/self.part)
            if not w.can(1+5*parts,3*spec.size):break
            w.tick(spec.size,"source")
            rec=copy_item(spec,d,self.source,io,self.prefix,seq,self.mode,self.h,self.part)
            self.l.save(seq,rec);n+=1
        self.guard();return n
    def verify_window(self,w):
        self.guard();self.l.validate();io=self.lift(w);n=0
        for seq,raw in self.l.db.execute("SELECT seq,record FROM items WHERE record IS NOT NULL AND reader IS NULL ORDER BY seq"):
            rec=strict_json(raw);item=rec["item"];refs=validate_record(rec,item,scope(self.b["installation"]),self.mode,self.h,self.part)
            if not w.can(2*len(refs),item["size"]):break
            sha=hashlib.sha256()
            for r in refs:sha.update(get_checked(io,r,self.mode,self.h,self.part))
            need(sha.hexdigest()==rec["sha256"],"whole_object_hash")
            self.l.verified(seq,rec);n+=1
        self.guard();return n
    def finalize(self,w,index_path):
        self.guard();count=self.l.validate()
        need(self.l.db.execute("SELECT count(*) FROM items WHERE reader IS NULL").fetchone()[0]==0,"independent_closure_incomplete")
        size=self.l.db.execute("SELECT coalesce(sum(length(record)+1),0) FROM items").fetchone()[0]
        # Conservative final shard budget; not a full-production capacity claim.
        bound=math.ceil(size/(MAX_SHARD//2))+1
        need(w.can(4*bound+4,4*(size+bound*16384)+2*MAX_ROOT),"manifest_window_budget")
        io=self.lift(w);idx=Index(index_path);sw=ShardWriter(io,self.seal,self.prefix,self.mode,self.h,MAX_SHARD)
        try:
            for raw, in self.l.db.execute("SELECT record FROM items ORDER BY seq"):
                rec=strict_json(raw);item=rec["item"];idx.add(item)
                for ref in validate_record(rec,item,scope(self.b["installation"]),self.mode,self.h,self.part):idx.add_ref(ref)
                sw.add(rec)
            digest,counts=idx.inventory();need(digest==self.b["snapshot_sha256"] and idx.count==count,"closure_digest")
            shards=sw.finish()
            # Before global COMPLETE, independently read every sealed shard
            # and compare canonical records to authenticated verified journal.
            from backup_schema2_prototype import read_shards
            observed=read_shards({"shards":shards},io,self.open,self.prefix,self.mode,self.h)
            for raw, in self.l.db.execute("SELECT record FROM items ORDER BY seq"):
                need(canon(next(observed,None))==raw,"shard_closure_mismatch")
            need(next(observed,None) is None,"shard_closure_extra")
            self.guard()
            root=dict(schema=2,installation=self.b["installation"],checkpoint=self.b["checkpoint"],
                      status="UPLOADED_UNVERIFIED",snapshot_sha256=digest,image_ids=IMAGES,
                      mode=self.mode,horizon=self.h,part_size=self.part,record_count=count,counts=counts,shards=shards)
            raw=canon(root);need(len(raw)<=MAX_ROOT,"root_marker_limit")
            ref=put_checked(io,self.prefix+"COMPLETE.json",raw,self.prefix,self.mode,self.h,MAX_ROOT)
            return dict(schema=2,installation=self.b["installation"],checkpoint=self.b["checkpoint"],
                        snapshot_sha256=digest,root=ref.document(),mode=self.mode,horizon=self.h)
        finally:idx.close()
