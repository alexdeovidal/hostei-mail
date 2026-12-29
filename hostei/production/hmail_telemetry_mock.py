"""Hmail telemetry / inventory read-only bridge fixture. Zero external IO.
Separate identity attestations are HMAC synthetic; production mTLS + public
signature verifiers, exact provider permissions and DB/outbox remain gates.
"""
from dataclasses import dataclass
from datetime import datetime,timezone,timedelta
import hashlib
import hmac
import json
import os
import re
import sqlite3
import stat
from pathlib import Path

UTC=timezone.utc
OID=re.compile(r"[0-9a-f]{32}")
SHA=re.compile(r"[0-9a-f]{64}")
KINDS={"stalwart","storage","backup","vps"}
MAX_FRESH={"stalwart":300,"storage":3600,"backup":90000,"vps":300}
INT_MAX=2**63-1
class TelemetryGate(Exception):pass

def need(ok,why):
    if not ok:raise TelemetryGate(why)
def now():return datetime.now(UTC)
def canon(doc):return json.dumps(doc,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def stamp(v):
    try:t=datetime.fromisoformat(v)
    except:raise TelemetryGate("invalid_timestamp") from None
    need(t.tzinfo is not None,"timezone_required");return t.astimezone(UTC)
def opaque(v):return isinstance(v,str) and bool(OID.fullmatch(v))
def validsha(v):return isinstance(v,str) and bool(SHA.fullmatch(v))
def n(v,max_v=INT_MAX):return type(v) is int and 0<=v<=max_v
def exact(doc,fields):need(isinstance(doc,dict) and set(doc)==set(fields),"unexpected_fields")

@dataclass(frozen=True)
class Binding:
    identity:str
    installation:str
    tenant:str
    kind:str
    fixture_key:bytes
    vps:str

def validate_payload(kind,p):
    if kind=="stalwart":
        if isinstance(p,dict) and p.get("source")=="STALWART_QUERY_ONLY":
            exact(p,("account_objects","domain_count","account_usage_bytes","quota_bytes","queue_depth","abuse_counters","source"))
            need(n(p["account_objects"],10**6) and p["domain_count"]==1,"query_count")
            need(all(p[k] is None for k in ("account_usage_bytes","quota_bytes","queue_depth","abuse_counters")),"unproved_metric_must_be_unknown")
            return p
        exact(p,("accounts","domains","quota_bytes","used_bytes","queue_depth","submitted_5m","rejected_5m",
                "spam_detected_5m","auth_failures_5m","spf","dkim","dmarc","feature_source"))
        for k in ("accounts","domains","quota_bytes","used_bytes","queue_depth","submitted_5m","rejected_5m","spam_detected_5m","auth_failures_5m"):
            need(n(p[k]),"counter_type")
        for k in ("spf","dkim","dmarc"):need(p[k] in ("OK","PENDENTE","INDETERMINADO"),"mail_auth_state")
        need(p["feature_source"] in ("FIXTURE_AGGREGATE","UNAVAILABLE"),"feature_source")
        need(p["feature_source"]!="UNAVAILABLE","unavailable_not_zero")
    elif kind=="storage":
        exact(p,("current_objects","current_bytes","version_count","version_bytes","delete_markers","prefix_proved",
                 "provider","storage_identity_attested"))
        for k in ("current_objects","current_bytes","version_count","version_bytes","delete_markers"):need(n(p[k]),"counter_type")
        need(p["version_count"]>=p["current_objects"] and p["version_bytes"]>=p["current_bytes"],"storage_consistency")
        need(p["prefix_proved"] is True and p["storage_identity_attested"] is True and p["provider"]=="FIXTURE_B2","storage_scope_unproved")
    elif kind=="backup":
        exact(p,("status","receipt_sha256","checkpoint_utc","retention_until_utc","restore_status","restore_evidence_sha256","restore_utc"))
        need(p["status"] in ("UPLOADED_UNVERIFIED","REMOTE_CLOSURE_VERIFIED_PENDING_NATIVE_RESTORE",
                            "CHAIN_VERIFIED_INCREMENTAL","FULL_RESTORE_VERIFIED","FAILED"),"backup_state")
        need(validsha(p["receipt_sha256"]),"receipt_digest")
        cp=stamp(p["checkpoint_utc"]);ret=stamp(p["retention_until_utc"])
        need(cp<=now()+timedelta(minutes=1) and ret>=cp+timedelta(days=30),"checkpoint_retention")
        need(p["restore_status"] in ("NOT_TESTED","FAILED","VERIFIED"),"restore_status")
        if p["restore_status"]=="VERIFIED":
            need(validsha(p["restore_evidence_sha256"]) and cp<=stamp(p["restore_utc"])<=now()+timedelta(minutes=1),"restore_evidence")
        else:need(p["restore_evidence_sha256"] is None and p["restore_utc"] is None,"restore_false_evidence")
        if p["status"]=="FULL_RESTORE_VERIFIED":need(p["restore_status"]=="VERIFIED","full_restore_requires_evidence")
    elif kind=="vps":
        exact(p,("vps","cpu_pct","memory_pct","disk_free_bytes","smtp_ready","jmap_ready","assignment"))
        need(opaque(p["vps"]) and p["assignment"] in ("DEDICADA","COMPARTILHADA"),"vps_scope")
        need(n(p["cpu_pct"],100) and n(p["memory_pct"],100) and n(p["disk_free_bytes"]),"health_counter")
        need(type(p["smtp_ready"]) is bool and type(p["jmap_ready"]) is bool,"health_boolean")
    else:raise TelemetryGate("kind")
    return p

def sign_fixture(binding,doc):return hmac.new(binding.fixture_key,canon(doc),hashlib.sha256).hexdigest()

class ReadOnlyCollectors:
    """Allowlisted adapter methods return aggregated data. No generic call,
    mailbox fetch, write, credential handling or arbitrary queries."""
    def __init__(self,binding,provider):
        self.binding=binding;self.provider=provider
    def collect(self,seq,observed=None):
        b=self.binding;kind=b.kind
        # Contract scoped by immutable installation and tenant from binding,
        # not user input. In production these methods must use distinct
        # provider auth and enforce deny-by-default service account.
        method={
          "stalwart":"mail_counters", "storage":"storage_counters", "backup":"backup_receipt_projection", "vps":"health_counters"
        }[kind]
        payload=getattr(self.provider,method)(b.installation,b.tenant,b.vps)
        validate_payload(kind,payload)
        doc=dict(identity=b.identity,installation=b.installation,tenant=b.tenant,kind=kind,
                 seq=seq,observed=(observed or now()).isoformat(),payload=payload)
        return doc,sign_fixture(b,doc)

class TelemetryStore:
    def __init__(self,path,bindings,fixture_sequential_http=False):
        self.path=Path(path);s=self.path.parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and s.st_mode&0o077==0,"private_database_dir")
        if self.path.exists():
            s=self.path.lstat();need(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_mode&0o077==0,"private_db")
        else:
            fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600);os.close(fd)
        self.bindings={}
        scopes=set();secret_fingerprints=set()
        for b in bindings:
            need(all(opaque(x) for x in (b.identity,b.installation,b.tenant,b.vps)) and b.kind in KINDS,"binding_fields")
            need(b.identity not in self.bindings and len(b.fixture_key)>=32,"binding_identity")
            scope=(b.installation,b.tenant,b.kind)
            fp=hashlib.sha256(b.fixture_key).hexdigest()
            need(scope not in scopes and fp not in secret_fingerprints,"binding_overlap")
            scopes.add(scope);secret_fingerprints.add(fp);self.bindings[b.identity]=b
        self.db=sqlite3.connect(self.path,isolation_level=None,check_same_thread=not fixture_sequential_http)
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript("""CREATE TABLE IF NOT EXISTS projections(identity TEXT PRIMARY KEY, installation TEXT, tenant TEXT,
             kind TEXT, seq INTEGER, observed TEXT, doc TEXT, doc_hash TEXT);
          CREATE TABLE IF NOT EXISTS audit(seqid INTEGER PRIMARY KEY AUTOINCREMENT, identity TEXT, doc_hash TEXT);""")
    def close(self):self.db.close()
    def ingest(self,doc,signature,when=None):
        when=when or now()
        exact(doc,("identity","installation","tenant","kind","seq","observed","payload"))
        b=self.bindings.get(doc["identity"]);need(b is not None,"unknown_service_identity")
        need((doc["installation"],doc["tenant"],doc["kind"])==(b.installation,b.tenant,b.kind),"service_scope_mismatch")
        need(type(signature) is str and hmac.compare_digest(sign_fixture(b,doc),signature),"service_signature")
        need(type(doc["seq"]) is int and 0<doc["seq"]<=INT_MAX,"sequence")
        observed=stamp(doc["observed"])
        need(when-timedelta(seconds=MAX_FRESH[b.kind])<=observed<=when+timedelta(seconds=60),"sample_not_fresh")
        validate_payload(b.kind,doc["payload"])
        if b.kind=="vps":need(doc["payload"]["vps"]==b.vps,"vps_assignment_mismatch")
        dh=hashlib.sha256(canon(doc)).hexdigest();self.db.execute("BEGIN IMMEDIATE")
        try:
            previous=self.db.execute("SELECT seq,observed,doc_hash FROM projections WHERE identity=?",(b.identity,)).fetchone()
            if previous:
                need(doc["seq"]>=previous[0] and observed>=stamp(previous[1]),"replay_or_rollback")
                if doc["seq"]==previous[0]:
                    need(previous[2]==dh,"sequence_conflict")
                    self.db.commit();return "DUPLICATE"
            self.db.execute("INSERT OR REPLACE INTO projections VALUES(?,?,?,?,?,?,?,?)",
                (b.identity,b.installation,b.tenant,b.kind,doc["seq"],observed.isoformat(),canon(doc).decode(),dh))
            self.db.execute("INSERT INTO audit(identity,doc_hash)VALUES(?,?)",(b.identity,dh))
            self.db.commit();return "INGESTED"
        except Exception:self.db.rollback();raise
    def read_model(self,role,tenants=None,when=None):
        need(role in ("master","auditor","operador","seguranca","cliente"),"role_denied")
        when=when or now()
        if role=="cliente":
            need(isinstance(tenants,set) and len(tenants)==1 and all(opaque(t) for t in tenants),"tenant_session_required")
        elif tenants is not None:
            need(isinstance(tenants,set) and all(opaque(t) for t in tenants),"tenant_filter")
        result={}
        for b in self.bindings.values():
            if tenants is not None and b.tenant not in tenants:continue
            # No details of other workloads sharing VPS for a client.
            if role=="cliente" and b.kind in ("vps","backup"):continue
            d=result.setdefault(b.tenant,{"installation":b.installation,"signals":{}})
            need(d["installation"]==b.installation,"ambiguous_installation")
            row=self.db.execute("SELECT observed,doc FROM projections WHERE identity=?",(b.identity,)).fetchone()
            if not row:
                d["signals"][b.kind]={"state":"SEM_DADOS","data":None};continue
            if when-stamp(row[0])>timedelta(seconds=MAX_FRESH[b.kind]):
                d["signals"][b.kind]={"state":"DESATUALIZADO","data":None,"observed":row[0]};continue
            p=json.loads(row[1])["payload"]
            if b.kind=="backup":
                state="VERIFICAÇÃO_PENDENTE"
                if stamp(p["retention_until_utc"])<when:state="RETENÇÃO_EXPIRADA"
                elif when-stamp(p["checkpoint_utc"])>timedelta(hours=36):state="CHECKPOINT_ATRASADO"
                elif p["status"]=="FULL_RESTORE_VERIFIED":
                    state="RESTORE_VERIFICADO"
                elif p["status"] in ("CHAIN_VERIFIED_INCREMENTAL","REMOTE_CLOSURE_VERIFIED_PENDING_NATIVE_RESTORE"):
                    state="INTEGRIDADE_VERIFICADA_RESTORE_PENDENTE"
                elif p["status"]=="FAILED":state="FALHA"
                p={**p,"display_state":state}
            d["signals"][b.kind]={"state":"ATUAL","observed":row[0],"data":p}
        return result
