"""Offline Hmail tenant provisioning pool prototype. SQLite + mock evidence.
No B2 APIs, network, credentials, deployment, DNS or customer data.
In production, attestation must be signed by independent custodian, not HMAC
keys shared with the online control plane; implement durable secret broker.
"""
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import sqlite3
import stat
from pathlib import Path

UTC=dt.timezone.utc
ID=re.compile(r"[0-9a-f]{32}")
BUCKET=re.compile(r"[a-z0-9][a-z0-9-]{4,60}[a-z0-9]")
HANDLE=re.compile(r"vault://fixture/[0-9a-f]{32}")
ROLE_CAPS={
 "active_runtime":{"listFiles","readFiles","writeFiles"},
 "active_backup_reader":{"listFiles","readFiles"},
 "backup_writer":{"writeFiles","writeFileRetentions"},
 "backup_recovery":{"listFiles","readFiles","readFileRetentions"},
}
MAX_TENANT=2*1024**4
MAX_POOL=50 # standard 100 bucket/account theoretical ceiling, 2 per slot; actual lower
ALERT_FREE=2
MIN_EXPIRY=dt.timedelta(days=45)
class GateError(Exception):pass

def need(ok,reason):
    if not ok: raise GateError(reason)

def now():return dt.datetime.now(UTC)
def canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(v):return hashlib.sha256(canonical(v)).hexdigest()
def datetime_of(v):
    try: result=dt.datetime.fromisoformat(v)
    except: raise GateError("invalid_timestamp") from None
    need(result.tzinfo is not None,"timezone_required")
    return result.astimezone(UTC)

class MockCustodian:
    """Synthetic attester only. Production asymmetric signing key offline,
    public evidence parser verifies fingerprint and challenge freshness."""
    def __init__(self,fixture_key):need(isinstance(fixture_key,bytes) and len(fixture_key)>=32,"fixture_key");self.key=fixture_key
    def sign(self,doc):return hmac.new(self.key,canonical(doc),hashlib.sha256).hexdigest()
    def verify(self,doc,signature):need(hmac.compare_digest(self.sign(doc),signature),"custody_signature")

def validate_slot(slot,when):
    need(set(slot)=={"slot","active_bucket","backup_bucket","active_prefix","backup_prefix","roles",
                     "max_bytes","private","encrypted","object_lock","lock_days","region","expiry","created"},
         "slot_fields")
    sid=slot["slot"];need(isinstance(sid,str) and ID.fullmatch(sid),"slot_id")
    a,b=slot["active_bucket"],slot["backup_bucket"]
    need(isinstance(a,str) and BUCKET.fullmatch(a) and isinstance(b,str) and BUCKET.fullmatch(b) and a!=b,"dedicated_buckets")
    need(slot["active_prefix"]=="production/" and slot["backup_prefix"]=="checkpoints/"+sid+"/","prefix_scope")
    need(slot["private"] is True and slot["encrypted"] is True and slot["object_lock"]=="COMPLIANCE"
         and slot["lock_days"]==30,"private_encryption_lock")
    need(type(slot["max_bytes"]) is int and 0<slot["max_bytes"]<=MAX_TENANT,"slot_capacity")
    need(isinstance(slot["region"],str) and re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)+",slot["region"]),"region")
    need(datetime_of(slot["created"])<=when and datetime_of(slot["expiry"])>=when+MIN_EXPIRY,"slot_expiry")
    need(set(slot["roles"])==set(ROLE_CAPS),"roles")
    handles=set()
    for name,role in slot["roles"].items():
        need(set(role)=={"bucket","prefix","capabilities","secret_ref","key_id_sha256"},"role_fields")
        expected=(a,slot["active_prefix"]) if name.startswith("active_") else (b,slot["backup_prefix"])
        need((role["bucket"],role["prefix"])==expected,"role_exact_scope")
        need(isinstance(role["capabilities"],list) and len(role["capabilities"])==len(set(role["capabilities"]))
             and set(role["capabilities"])==ROLE_CAPS[name],"role_not_least_privilege")
        handle=role["secret_ref"];need(isinstance(handle,str) and HANDLE.fullmatch(handle) and handle not in handles,"distinct_scoped_secret")
        need(isinstance(role["key_id_sha256"],str) and re.fullmatch(r"[0-9a-f]{64}",role["key_id_sha256"]),"key_fingerprint")
        handles.add(handle)
    need(len({x["key_id_sha256"] for x in slot["roles"].values()})==4,"distinct_key_ids")
    return slot

class Pool:
    def __init__(self,path,custodian,fixture_sequential_http=False):
        self.path=Path(path);self.custodian=custodian
        s=self.path.parent.lstat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and s.st_mode&0o077==0,"private_directory")
        if self.path.exists():
            s=self.path.lstat();need(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_mode&0o077==0,"private_database")
        else:
            fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_WRONLY,0o600);os.close(fd)
        # Optional cross-thread handoff only for the single-threaded loopback
        # test server. No concurrent shared connection in production.
        self.db=sqlite3.connect(self.path,timeout=10,isolation_level=None,check_same_thread=not fixture_sequential_http)
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript("""
          CREATE TABLE IF NOT EXISTS slots(id TEXT PRIMARY KEY, active_bucket TEXT UNIQUE, backup_bucket TEXT UNIQUE,
            doc TEXT NOT NULL, sig TEXT NOT NULL, status TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS roles(key_fp TEXT PRIMARY KEY, secret_ref TEXT UNIQUE, slot TEXT REFERENCES slots(id));
          CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY, tenant TEXT UNIQUE, req_hash TEXT, slot TEXT UNIQUE REFERENCES slots(id),
            bytes INTEGER, stage TEXT, proof_hash TEXT);
          CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY AUTOINCREMENT,event TEXT,subject TEXT,prev TEXT,chain TEXT);
        """)
    def close(self):self.db.close()
    def _tx(self):self.db.execute("BEGIN IMMEDIATE")
    def _audit(self,event,subject):
        r=self.db.execute("SELECT chain FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        p=r[0] if r else "0"*64
        h=digest([p,event,subject])
        self.db.execute("INSERT INTO audit(event,subject,prev,chain)VALUES(?,?,?,?)",(event,subject,p,h))
    def add_attested_slot(self,slot,signature):
        self.custodian.verify(slot,signature);validate_slot(slot,now());sid=slot["slot"]
        self._tx()
        try:
            r=self.db.execute("SELECT doc,sig FROM slots WHERE id=?",(sid,)).fetchone()
            if r:
                need(json.loads(r[0])==slot and r[1]==signature,"slot_collision")
            else:
                need(self.db.execute("SELECT COUNT(*) FROM slots").fetchone()[0]<MAX_POOL,"pool_limit")
                for bucket in (slot["active_bucket"],slot["backup_bucket"]):
                    need(not self.db.execute("SELECT 1 FROM slots WHERE active_bucket=? OR backup_bucket=?",(bucket,bucket)).fetchone(),"cross_slot_bucket_reuse")
                self.db.execute("INSERT INTO slots VALUES(?,?,?,?,?,?)",(sid,slot["active_bucket"],slot["backup_bucket"],canonical(slot).decode(),signature,"FREE"))
                for r in slot["roles"].values():
                    self.db.execute("INSERT INTO roles VALUES(?,?,?)",(r["key_id_sha256"],r["secret_ref"],sid))
                self._audit("attested_slot",sid)
            self.db.commit()
        except sqlite3.IntegrityError:
            self.db.rollback();raise GateError("cross_slot_role_reuse") from None
        except Exception:self.db.rollback();raise

    def reserve(self,request):
        need(set(request)=={"request","tenant","estimated_bytes"},"request_fields")
        rid,tenant,estimated=request["request"],request["tenant"],request["estimated_bytes"]
        need(isinstance(rid,str) and ID.fullmatch(rid) and isinstance(tenant,str) and ID.fullmatch(tenant),"opaque_identity_required")
        need(type(estimated) is int and 0<estimated<=MAX_TENANT,"tenant_quota")
        rh=digest(request);self._tx()
        try:
            old=self.db.execute("SELECT req_hash,slot,stage FROM tasks WHERE id=?",(rid,)).fetchone()
            if old:
                need(old[0]==rh,"idempotency_conflict");result={"slot":old[1],"stage":old[2]}
            else:
                need(not self.db.execute("SELECT 1 FROM tasks WHERE tenant=?",(tenant,)).fetchone(),"tenant_already_reserved")
                chosen=None
                for row in self.db.execute("SELECT id,doc,sig FROM slots WHERE status='FREE' ORDER BY id"):
                    doc=json.loads(row[1]);self.custodian.verify(doc,row[2])
                    if datetime_of(doc["expiry"])<now()+MIN_EXPIRY or doc["max_bytes"]<estimated:continue
                    validate_slot(doc,now());chosen=row[0];break
                need(chosen is not None,"pool_exhausted_or_capacity")
                self.db.execute("UPDATE slots SET status='RESERVED' WHERE id=?",(chosen,))
                self.db.execute("INSERT INTO tasks VALUES(?,?,?,?,?,?,?)",(rid,tenant,rh,chosen,estimated,"RESERVED",None))
                self._audit("reserved",rid)
                result={"slot":chosen,"stage":"RESERVED"}
            self.db.commit();return result
        except Exception:self.db.rollback();raise
    def apply_evidence(self,evidence,signature):
        """Independent attestation of real future gates. Never automatically
        releases a reservation, sends MX, or exposes raw secrets."""
        self.custodian.verify(evidence,signature)
        need(set(evidence)=={"request","slot","stage","observed","artifact","checks"},"evidence_fields")
        rid=evidence["request"];need(isinstance(rid,str) and ID.fullmatch(rid),"request_id")
        need(isinstance(evidence["artifact"],str) and re.fullmatch(r"[0-9a-f]{64}",evidence["artifact"]),"artifact_digest")
        ts=datetime_of(evidence["observed"]);need(now()-dt.timedelta(minutes=30)<=ts<=now()+dt.timedelta(minutes=1),"stale_evidence")
        transitions={
           "STAGED":("RESERVED",{"scope_reproved","encryption","quota","unique_runtime","source_preserved"}),
           "MIGRATED":("STAGED",{"source_preserved","mime","folders","accounts","collaboration","delta"}),
           "RESTORE_VERIFIED":("MIGRATED",{"native_restore","closure","retention","source_preserved"}),
           "CUTOVER_READY":("RESTORE_VERIFIED",{"fresh_delta","smtp_send_receive","mx_plan","rollback","source_preserved"}),
        }
        target=evidence["stage"];need(target in transitions,"unsupported_transition")
        prev,checks=transitions[target];need(evidence["checks"]=={k:True for k in checks},"missing_required_evidence")
        eh=digest(evidence);self._tx()
        try:
            row=self.db.execute("SELECT slot,stage,proof_hash FROM tasks WHERE id=?",(rid,)).fetchone()
            need(row and row[0]==evidence["slot"],"cross_tenant_evidence")
            if row[1]==target:need(row[2]==eh,"evidence_conflict")
            else:
                need(row[1]==prev,"out_of_order")
                self.db.execute("UPDATE tasks SET stage=?,proof_hash=? WHERE id=?",(target,eh,rid))
                self._audit(target,rid)
            self.db.commit();return target
        except Exception:self.db.rollback();raise
    def hold(self,request):
        self._tx()
        try:
            r=self.db.execute("SELECT slot FROM tasks WHERE id=?",(request,)).fetchone();need(r,"unknown_request")
            self.db.execute("UPDATE tasks SET stage='HOLD' WHERE id=?",(request,));self.db.execute("UPDATE slots SET status='HOLD' WHERE id=?",(r[0],))
            self._audit("hold",request);self.db.commit()
        except Exception:self.db.rollback();raise
    def report(self):
        free=self.db.execute("SELECT doc FROM slots WHERE status='FREE'").fetchall()
        eligible=sum(datetime_of(json.loads(r[0])["expiry"])>=now()+MIN_EXPIRY for r in free)
        r=self.db.execute("SELECT chain FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        return {"eligible_free":eligible,"replenish_before_exhausted":eligible<=ALERT_FREE,
                "stages":dict(self.db.execute("SELECT stage,COUNT(*) FROM tasks GROUP BY stage")),
                "audit_head":r[0] if r else "0"*64}
