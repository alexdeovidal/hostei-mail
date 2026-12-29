"""Prototype durable resume journal, authenticated and root-private.

Resume same frozen inventory with a NEW attempt/checkpoint prefix. Completed
items may reuse exact part versions only after independent actual-lock proof.
Never retry an ambiguous COMPLETE marker; the durable separate intent guard
blocks even if SQLite metadata is rolled back. No production reconciliation
CLI, no secrets/network. HMAC key must be separate, root-only and retained.
"""
import fcntl
import hashlib
import hmac
import os
from pathlib import Path
import sqlite3
import stat

from backup_schema2_prototype import (
    GateError, canon, strict_json, need, exact_fields, validate_item, check_digest,
    checkpoint_prefix, validate_retention, MAX_PART, MOTOR_ID, WEB_ID
)

def private_parent(path):
    st=path.parent.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and st.st_mode&0o077==0,
         "resume_private_parent_required")

def private_regular(path):
    st=path.lstat()
    need(stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode)
         and st.st_uid==os.getuid() and st.st_mode&0o077==0,
         "resume_private_file_required")
    return path

def durable_new(path, data):
    # Exclusive, non-following creation; directory fsync anchors the intent
    # across crash. Never unlink/reuse a previous attempt/marker intent file.
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(data);f.flush();os.fsync(f.fileno())
    dfd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(dfd)
    finally:os.close(dfd)

def fields_from_event(event):
    exact_fields(event,("type","value"),"journal_event_fields")
    if event["type"]=="record":
        item=event["value"].get("item")
        validate_item(item)
        return item["kind"],item["key"],item["source_version"],item["size"]
    need(event["type"] in ("binding","attempt","marker_intent","committed"),
         "journal_event_type")
    return None,None,None,None

def binding_doc(installation,snapshot_digest,mode,horizon,part_size,image_ids):
    need(check_digest(snapshot_digest) and mode in ("COMPLIANCE","GOVERNANCE") and
         type(part_size) is int and 1024<=part_size<=MAX_PART and
         image_ids=={"motor":MOTOR_ID,"webmail":WEB_ID},"resume_binding")
    return dict(installation=installation,snapshot_sha256=snapshot_digest,mode=mode,
                horizon=horizon,part_size=part_size,image_ids=image_ids)

class ResumeJournal:
    def __init__(self,path,key_file,binding):
        self.path=Path(path);private_parent(self.path)
        key_file=Path(key_file);private_parent(key_file)
        secret=private_regular(key_file).read_bytes()
        need(len(secret)==32,"resume_hmac_key_length")
        self._key=secret
        self.binding=binding
        self.marker_guard=self.path.with_suffix(".marker-intent")
        lock_path=self.path.with_suffix(".lock")
        lock_fd=os.open(lock_path,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
        self.lock=os.fdopen(lock_fd,"a+b")
        try:
            private_regular(lock_path)
            fcntl.flock(self.lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except Exception:
            self.lock.close()
            raise GateError("resume_locked") from None
        try:
            self.db=None
            fresh=not self.path.exists()
            if fresh:
                durable_new(self.path,b"")
            private_regular(self.path)
            self.db=sqlite3.connect(self.path)
            self.db.execute("PRAGMA journal_mode=DELETE")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("PRAGMA cache_size=-4096")
            self.db.execute("PRAGMA temp_store=FILE")
            self.db.execute("CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY,prev TEXT,body BLOB,mac TEXT,kind TEXT,k TEXT,src TEXT,size INTEGER)")
            self.db.execute("CREATE INDEX IF NOT EXISTS event_lookup ON events(kind,k,src,size,seq)")
            self.seq=0;self.head="0"*64;self.attempt=None;self.intent=None;self.committed=None
            if fresh:
                self._append({"type":"binding","value":binding})
            self._validate_chain()
        except Exception:
            if self.db is not None:self.db.close()
            self.lock.close()
            raise

    def _mac(self,seq,prev,event):
        return hmac.new(self._key,canon({"seq":seq,"previous":prev,"event":event}),hashlib.sha256).hexdigest()

    def _intent_guard(self,intent):
        return canon(dict(intent=intent,hmac=hmac.new(self._key,canon(intent),hashlib.sha256).hexdigest()))

    def _validate_chain(self):
        seq=0;head="0"*64;binding_seen=False;attempt=None;intent=None;committed=None
        for row in self.db.execute("SELECT seq,prev,body,mac,kind,k,src,size FROM events ORDER BY seq"):
            n,prev,body,mac,*cols=row
            event=strict_json(body)
            need(n==seq+1 and prev==head and hmac.compare_digest(mac,self._mac(n,prev,event)),
                 "resume_journal_authentication_failed")
            need(tuple(cols)==fields_from_event(event),"resume_journal_index_mismatch")
            typ=event["type"];value=event["value"]
            if typ=="binding":
                need(n==1 and not binding_seen and value==self.binding,"resume_binding_mismatch")
                binding_seen=True
            elif typ=="attempt":
                need(binding_seen and intent is None and committed is None,"resume_event_order")
                checkpoint_prefix(self.binding["installation"],value)
                attempt=value
                f=self.path.parent/("attempt-"+value)
                need(private_regular(f).read_bytes()==self._intent_guard({"attempt":value}),"resume_attempt_guard")
            elif typ=="record":
                need(attempt is not None and intent is None and committed is None,"resume_event_order")
            elif typ=="marker_intent":
                exact_fields(value,("checkpoint","key","sha256"),"resume_intent_fields")
                need(attempt==value["checkpoint"] and intent is None and check_digest(value["sha256"]),
                     "resume_event_order")
                intent=value
            elif typ=="committed":
                need(intent is not None and committed is None and value.get("checkpoint")==intent["checkpoint"]
                     and value.get("root",{}).get("key")==intent["key"]
                     and value.get("root",{}).get("sha256")==intent["sha256"],"resume_event_order")
                committed=value
            seq,head=n,mac
        need(binding_seen,"resume_binding_missing")
        # Guard may exist before DB commit (crash between fsync and DB
        # transaction). That is an unresolved marker, not permission to retry.
        if self.marker_guard.exists() or self.marker_guard.is_symlink():
            body=private_regular(self.marker_guard).read_bytes()
            need(intent is not None and hmac.compare_digest(body,self._intent_guard(intent)),
                 "marker_reconcile_required")
        else:
            need(intent is None,"marker_reconcile_required")
        self.seq,self.head,self.attempt,self.intent,self.committed=seq,head,attempt,intent,committed

    def _append(self,event):
        seq=self.seq+1
        mac=self._mac(seq,self.head,event)
        cols=fields_from_event(event)
        with self.db:
            self.db.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?,?)",
                            (seq,self.head,canon(event),mac,*cols))
        self.seq,self.head=seq,mac

    def begin(self,installation,checkpoint,snapshot_digest,mode,horizon,part_size,image_ids):
        binding=binding_doc(installation,snapshot_digest,mode,horizon,part_size,image_ids)
        need(binding==self.binding,"resume_binding_mismatch")
        need(self.intent is None and not self.marker_guard.exists(),"marker_reconcile_required")
        need(self.committed is None,"resume_already_committed")
        checkpoint_prefix(installation,checkpoint)
        validate_retention(checkpoint,mode,horizon)
        try:
            durable_new(self.path.parent/("attempt-"+checkpoint),self._intent_guard({"attempt":checkpoint}))
        except FileExistsError:
            raise GateError("resume_attempt_reuse_forbidden") from None
        self._append({"type":"attempt","value":checkpoint})
        self.attempt=checkpoint

    def lookup(self,item):
        need(self.attempt is not None and self.intent is None,"resume_not_active")
        row=self.db.execute("SELECT body FROM events WHERE kind=? AND k=? AND src=? AND size=? "
                            "ORDER BY seq DESC LIMIT 1",(item["kind"],item["key"],item["source_version"],item["size"])).fetchone()
        if row is None:return None
        event=strict_json(row[0])
        need(event["type"]=="record" and event["value"]["item"]==item,"resume_lookup_mismatch")
        return event["value"]

    def save(self,record):
        need(self.attempt is not None and self.intent is None,"resume_not_active")
        self._append({"type":"record","value":record})

    def marker_prepare(self,checkpoint,key,sha):
        need(self.attempt==checkpoint and self.intent is None and check_digest(sha),
             "resume_marker_intent_order")
        need(key==checkpoint_prefix(self.binding["installation"],checkpoint)+"COMPLETE.json",
             "resume_marker_key")
        intent={"checkpoint":checkpoint,"key":key,"sha256":sha}
        try:durable_new(self.marker_guard,self._intent_guard(intent))
        except FileExistsError:raise GateError("marker_reconcile_required") from None
        self._append({"type":"marker_intent","value":intent})
        self.intent=intent

    def mark_committed(self,receipt):
        need(self.intent is not None and self.committed is None and
             receipt["checkpoint"]==self.intent["checkpoint"] and
             receipt["root"]["key"]==self.intent["key"] and
             receipt["root"]["sha256"]==self.intent["sha256"],"resume_commit_mismatch")
        self._append({"type":"committed","value":receipt})
        self.committed=receipt

    def close(self):
        self.db.close()
        self.lock.close()
