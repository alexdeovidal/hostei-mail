"""Private immutable shard intent/proof ledger for synthetic integration.
No command-line runner; all remote operations require separate role instances.
The source may never hold the reader signing private key.
"""
import base64
import hashlib
import fcntl
import json
import os
import re
import stat
import subprocess
import tempfile
import time
from raw_b2_transport import Hold, require, HEX, Scope, MAX_SHARD

CAP_FIRST = 200000000000
CAP_TOTAL = 400000000000
CAP_COST_MICRO = 5000000
# Conservative: bill all readback and reserved retries, no free egress assumed.
STORAGE_MICRO_PER_GB = 6950
EGRESS_MICRO_PER_GB = 10000
GB = 1000000000
MAX_PLAN = 16 * 1024 * 1024


def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def digest(x):
    return hashlib.sha256(canonical(x)).hexdigest()


def ceil_div(n, d):
    return (n + d - 1) // d


def estimate_micro(storage_bytes, egress_bytes, reserve_micro):
    require(all(type(x) is int and x >= 0 for x in (storage_bytes, egress_bytes, reserve_micro)), "budget")
    return (ceil_div(storage_bytes * STORAGE_MICRO_PER_GB, GB) +
            ceil_div(egress_bytes * EGRESS_MICRO_PER_GB, GB) + reserve_micro)


def private_dir(path):
    st = os.lstat(path)
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and
            stat.S_IMODE(st.st_mode) == 0o700, "private_dir")


def read_private(path, limit=MAX_PLAN):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        st=os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and
                stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1 and
                st.st_size <= limit, "private_file")
        data=f.read(limit+1)
        require(len(data)==st.st_size, "private_read")
        return data


def write_once(path, data):
    private_dir(os.path.dirname(path))
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(data); f.flush(); os.fsync(f.fileno())
    dfd=os.open(os.path.dirname(path),os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
    try: os.fsync(dfd)
    finally: os.close(dfd)


def exact_json(path):
    raw=read_private(path)
    try:
        value=json.loads(raw.decode("ascii"))
    except Exception:
        raise Hold("journal_corrupt")
    require(canonical(value)==raw,"journal_noncanonical")
    return value


class Plan:
    keys={"schema","snapshot","expected_records","expected_files","expected_file_bytes","scope_prefix",
          "deadline","retention_ms","first_cap","total_cap","prior_protected_bytes",
          "prior_egress_bytes","reserve_micro","signing_public_sha256","baseline"}
    def __init__(self, value, input_id, scope):
        require(isinstance(value,dict) and set(value) in (self.keys,self.keys|{"mode"}) and value["schema"]==1 and
                digest(value)==input_id, "plan_pin")
        require(HEX.fullmatch(value["snapshot"]) and HEX.fullmatch(value["signing_public_sha256"]),
                "plan_identity")
        for k in self.keys-{"schema","snapshot","scope_prefix","signing_public_sha256","baseline"}:
            require(type(value[k]) is int and value[k]>=0,"plan_numeric")
        require(value["scope_prefix"]==scope.prefix and value["deadline"]==scope.expires and
                value["retention_ms"]==scope.retention_ms and time.time()<value["deadline"],
                "scope_pin")
        require(0<value["expected_records"]<=2000000 and
                0<value["expected_files"]<=value["expected_records"] and
                0<value["expected_file_bytes"]<=value["first_cap"]<=CAP_FIRST and
                value["first_cap"]<=value["total_cap"]<=CAP_TOTAL and
                value["prior_protected_bytes"]<=value["total_cap"] and
                0<=value["reserve_micro"]<=CAP_COST_MICRO, "plan_caps")
        require(isinstance(value["baseline"],list) and len(value["baseline"])<=1,"baseline_count")
        for b in value["baseline"]:
            require(set(b)=={"receipt","version_id","retention_ms"},"baseline")
            scope.receipt(b["receipt"])
            require(isinstance(b["version_id"],str) and re.fullmatch(r"[A-Za-z0-9_-]{1,300}",b["version_id"]) and
                    type(b["retention_ms"]) is int and b["retention_ms"]>=scope.retention_ms,"baseline_proof")
        require(value.get("mode","full_snapshot_fixture") in ("full_snapshot_fixture","partial_partition"),"plan_mode")
        self.mode=value.get("mode","full_snapshot_fixture")
        self.p=value; self.id=input_id; self.scope=scope
        self.baseline_bytes=sum(b["receipt"]["bytes"] for b in value["baseline"])
        self.budget(0)
    def budget(self, proposed):
        v=self.p
        require(type(proposed) is int and 0<=proposed+self.baseline_bytes<=v["first_cap"],"generation_cap")
        total=v["prior_protected_bytes"]+proposed+self.baseline_bytes
        require(total<=v["total_cap"],"protected_total_cap")
        # Reserve one independent full GET per immutable intent, including pending.
        egress=v["prior_egress_bytes"]+proposed+self.baseline_bytes
        cost=estimate_micro(total,egress,v["reserve_micro"])
        require(cost<=CAP_COST_MICRO,"budget_cap")
        return cost


def sign_proof(plan, statement, private_key):
    """Independent custody only; private key never in source process."""
    require(type(statement) is dict and statement.get("plan")==plan.id,"proof_plan")
    st=os.lstat(private_key)
    require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and
            stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1,"signing_key_mode")
    p=subprocess.run(["openssl","dgst","-sha256","-sign",private_key],
                     input=canonical(statement),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=15)
    require(p.returncode==0 and 128<=len(p.stdout)<=1024,"signature_failed")
    return {"statement":statement,"signature":base64.b64encode(p.stdout).decode("ascii")}


def verify_signature(plan, envelope, pubkey):
    require(isinstance(envelope,dict) and set(envelope)=={"statement","signature"} and
            isinstance(envelope["statement"],dict),"proof_format")
    require(hashlib.sha256(read_private(pubkey,65536)).hexdigest()==plan.p["signing_public_sha256"],
            "public_key_pin")
    try:
        sig=base64.b64decode(envelope["signature"],validate=True)
    except Exception:
        raise Hold("signature_format")
    require(128<=len(sig)<=1024 and base64.b64encode(sig).decode("ascii")==envelope["signature"],
            "signature_format")
    with tempfile.TemporaryDirectory() as tmp:
        os.chmod(tmp,0o700)
        name=os.path.join(tmp,"sig")
        write_once(name,sig)
        p=subprocess.run(["openssl","dgst","-sha256","-verify",pubkey,"-signature",name],
                         input=canonical(envelope["statement"]),stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL,timeout=15)
    require(p.returncode==0 and envelope["statement"].get("plan")==plan.id,"signature_invalid")
    return envelope["statement"]


def packer_receipt(plan, box):
    require(set(box)=={"schema","snapshot","sequence","records","plain_bytes","stored_bytes","sha256","name"} and
            box["schema"]==1 and box["snapshot"]==plan.p["snapshot"] and
            type(box["sequence"]) is int and 0<=box["sequence"]<100000 and
            type(box["records"]) is int and 0<box["records"]<=8192 and
            type(box["plain_bytes"]) is int and 0<box["plain_bytes"]<=MAX_SHARD and
            type(box["stored_bytes"]) is int and 0<box["stored_bytes"]<=MAX_SHARD and
            HEX.fullmatch(box["sha256"]) and box["name"]=="shard-%08d.hraw"%box["sequence"],
            "packer_receipt")
    return box


def closure_receipt(plan, meta, transport, ready):
    require(set(meta)=={"schema","snapshot","plain_bytes","stored_bytes","sha256","name","manifest_sha256"} and
            meta["schema"]==1 and meta["snapshot"]==plan.p["snapshot"] and
            meta["name"]=="closure.hmeta" and meta["manifest_sha256"]==ready["manifest_sha256"] and
            meta["plain_bytes"]==ready["manifest_bytes"] and
            meta["stored_bytes"]==transport["bytes"] and meta["sha256"]==transport["sha256"] and
            type(meta["plain_bytes"]) is int and 0<meta["plain_bytes"]<=4*1024*1024,
            "closure_receipt")
    return meta

def verify_coverage(plan, coverage, packers):
    h=hashlib.sha256()
    for r in packers:h.update(canonical(r)+b"\n")
    require(set(coverage)=={"schema","snapshot","records","files","logical_file_bytes","plain_bytes","stored_bytes","shards","receipts_sha256","source_unchanged"} and
            coverage["schema"]==1 and coverage["source_unchanged"] is True and
            coverage["snapshot"]==plan.p["snapshot"] and
            coverage["records"]==plan.p["expected_records"] and
            coverage["files"]==plan.p["expected_files"] and
            coverage["logical_file_bytes"]==plan.p["expected_file_bytes"] and
            coverage["shards"]==len(packers) and
            coverage["records"]==sum(r["records"] for r in packers) and
            coverage["plain_bytes"]==sum(r["plain_bytes"] for r in packers) and
            coverage["stored_bytes"]==sum(r["stored_bytes"] for r in packers) and
            coverage["receipts_sha256"]==h.hexdigest(),"coverage")

def verify_partial(plan,coverage,packers):
    require(set(coverage)=={"status","global_complete","post_read_changed_files","post_read_changed_dirs","snapshot","records","stored_bytes"} and
            coverage["status"]=="PARTIAL" and coverage["global_complete"] is False and
            coverage["snapshot"]==plan.p["snapshot"] and coverage["records"]==plan.p["expected_records"] and
            coverage["records"]==sum(r["records"] for r in packers) and
            coverage["stored_bytes"]==sum(r["stored_bytes"] for r in packers) and
            all(type(coverage[k]) is int and coverage[k]>=0 for k in ("post_read_changed_files","post_read_changed_dirs")),"partial_coverage")

def transport_receipt(plan, stored_bytes, sha256, sha1):
    row={"key":plan.scope.object_key(sha256),"sha256":sha256,"sha1":sha1,"bytes":stored_bytes}
    return plan.scope.receipt(row)


def check_statement(plan,intent,proof):
    require(set(proof)=={"schema","plan","intent_sha256","receipt","version_id","retention_ms","verified_utc"} and
            proof["schema"]==1 and proof["plan"]==plan.id and
            proof["intent_sha256"]==digest(intent) and proof["receipt"]==intent["transport"] and
            isinstance(proof["version_id"],str) and re.fullmatch(r"[A-Za-z0-9_-]{1,300}",proof["version_id"]) and
            type(proof["retention_ms"]) is int and proof["retention_ms"]>=plan.p["retention_ms"] and
            type(proof["verified_utc"]) is int and 0<proof["verified_utc"]<=plan.p["deadline"] and
            proof["verified_utc"]<=int(time.time())+5,"proof_mismatch")
    return proof


def independent_prove(plan,intent,reader,private_key,restore_sink=None):
    require(reader.role=="reader","reader_only")
    got=reader.prove(intent["transport"],restore_sink=restore_sink)
    require({k:got[k] for k in intent["transport"]}==intent["transport"],"reader_mismatch")
    statement={"schema":1,"plan":plan.id,"intent_sha256":digest(intent),
               "receipt":intent["transport"],"version_id":got["version_id"],
               "retention_ms":got["retention_ms"],"verified_utc":int(time.time())}
    check_statement(plan,intent,statement)
    return sign_proof(plan,statement,private_key)


class Journal:
    """Immutable intention files and signed per-shard receipts. Holds
    an exclusive process lock; never copy journal files while active.
    Crash during any O_EXCL write => invalid/missing proof, fail closed.
    """
    def __init__(self,path,plan,pubkey,create=False):
        private_dir(path)
        self.path=path; self.plan=plan; self.pubkey=pubkey
        self.lockfd=os.open(os.path.join(path,'lock'),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        st=os.fstat(self.lockfd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1,'lock_mode')
        try: fcntl.flock(self.lockfd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError:
            os.close(self.lockfd);raise Hold('writer_locked')
        require(hashlib.sha256(read_private(pubkey,65536)).hexdigest()==plan.p["signing_public_sha256"],"public_key_pin")
        self.pfile=os.path.join(path,"plan.json")
        if create:write_once(self.pfile,canonical(plan.p))
        require(exact_json(self.pfile)==plan.p,"plan_drift")
        self._rows=None;self._bound=False
        self.records()
    def close(self):
        os.close(self.lockfd)
    def _name(self,seq,kind):
        require(type(seq) is int and 0<=seq<100000 and kind in ("intent","proof","ack","request"),"sequence")
        return os.path.join(self.path,"%08d.%s"%(seq,kind))
    def records(self):
        if self._rows is not None:return self._rows
        items={}
        for name in os.listdir(self.path):
            if name in ("plan.json","closure-ready.json","lock"):
                continue
            m=re.fullmatch(r"([0-9]{8})\.(intent|proof|ack|request)",name)
            require(m is not None,"unknown_journal_entry")
            seq=int(m.group(1));items.setdefault(seq,{})[m.group(2)]=exact_json(os.path.join(self.path,name))
        require(sorted(items)==list(range(len(items))),"sequence_gap")
        n=0;seen={b["receipt"]["key"] for b in self.plan.p["baseline"]}
        for seq in sorted(items):
            rec=items[seq]
            require("intent" in rec,"orphan_receipt")
            i=rec["intent"]
            require(set(i)=={"schema","plan","sequence","kind","packer","transport"} and
                    i["schema"]==1 and i["plan"]==self.plan.id and i["sequence"]==seq and
                    i["kind"] in ("shard","closure"),"intent_schema")
            self.plan.scope.receipt(i["transport"])
            require(i["transport"]["key"] not in seen,"duplicate_object")
            seen.add(i["transport"]["key"]);n+=i["transport"]["bytes"]
            if i["kind"]=="shard":
                p=packer_receipt(self.plan,i["packer"])
                require(p["sequence"]==seq and p["sha256"]==i["transport"]["sha256"] and
                        p["stored_bytes"]==i["transport"]["bytes"],"intent_packer")
            else:
                require(seq==len(items)-1 and os.path.exists(os.path.join(self.path,"closure-ready.json")),"closure_order")
                closure_receipt(self.plan,i["packer"],i["transport"],exact_json(os.path.join(self.path,"closure-ready.json")))
            if "request" in rec:require(rec["request"]=={"intent_sha256":digest(i)},"request_pin")
            if "ack" in rec:
                require(set(rec["ack"])=={"version_id"} and isinstance(rec["ack"]["version_id"],str),"ack_format")
            if "proof" in rec:
                p=check_statement(self.plan,i,verify_signature(self.plan,rec["proof"],self.pubkey))
                if "ack" in rec:require(rec["ack"]["version_id"]==p["version_id"],"ack_conflict")
            else:
                require(seq==len(items)-1,"previous_pending")
        self.plan.budget(n)
        self._rows=items
        return self._rows
    def bind_writer(self,writer):
        require(writer.role=="writer","writer_only")
        rows=self.records()
        expected={b["receipt"]["key"]:(b["receipt"],b["version_id"],True) for b in self.plan.p["baseline"]}
        for rec in rows.values():
            intent=rec["intent"];proof=rec.get("proof",{}).get("statement")
            version=proof["version_id"] if proof else rec.get("ack",{}).get("version_id")
            expected[intent["transport"]["key"]]=(intent["transport"],version,bool(proof or version))
        seen=set()
        for row in writer.versions(self.plan.scope.prefix):
            key=row.get("fileName")
            require(key in expected and key not in seen,"remote_unknown_or_duplicate")
            r,v,_=expected[key];got=writer._match(row,r)
            require(v is None or got==v,"remote_version_drift");seen.add(key)
        require(all(not needed or key in seen for key,(_,_,needed) in expected.items()),"remote_missing")
        # Pending receipt remains validation-only. Bind does not permit a retry.
        self._bound=True
    def prior_receipts(self):
        rows=self.records()
        require(all("proof" in x and x["intent"]["kind"]=="shard" for x in rows.values()),"pending_or_closed")
        return [rows[i]["intent"]["packer"] for i in sorted(rows)]
    def reserve(self,packer,transport,kind="shard"):
        rows=self.records();seq=len(rows)
        require(all("proof" in x and x["intent"]["kind"]=="shard" for x in rows.values()),"pending_or_closed")
        self.plan.scope.receipt(transport)
        require(transport["key"] not in {x["intent"]["transport"]["key"] for x in rows.values()} and transport["key"] not in {x["receipt"]["key"] for x in self.plan.p["baseline"]},"duplicate_object")
        if kind=="shard":
            require(not os.path.exists(os.path.join(self.path,"closure-ready.json")),"closure_already_prepared")
            packer_receipt(self.plan,packer)
            require(packer["sequence"]==seq and packer["stored_bytes"]==transport["bytes"] and
                    packer["sha256"]==transport["sha256"],"packer_transport")
        else:
            require(kind=="closure" and os.path.exists(os.path.join(self.path,"closure-ready.json")),"closure_not_ready")
            closure_receipt(self.plan,packer,transport,exact_json(os.path.join(self.path,"closure-ready.json")))
        self.plan.budget(sum(x["intent"]["transport"]["bytes"] for x in rows.values())+transport["bytes"])
        # O_EXCL intent is durable BEFORE PUT. Returning intent allows ONE immediate call only.
        intent={"schema":1,"plan":self.plan.id,"sequence":seq,"kind":kind,
                "packer":packer,"transport":transport}
        write_once(self._name(seq,"intent"),canonical(intent))
        self._rows[seq]={"intent":intent}
        return intent
    def send_new(self,packer,transport,writer,fp,kind="shard"):
        require(writer.role=="writer" and self._bound,"writer_not_bound")
        intent=self.reserve(packer,transport,kind)
        version=writer.upload_once(transport,fp)
        write_once(self._name(intent["sequence"],"ack"),canonical({"version_id":version}))
        self._rows[intent["sequence"]]["ack"]={"version_id":version}
        return intent
    def mark_proof_request(self,intent):
        rows=self.records();seq=intent["sequence"]
        require(seq==len(rows)-1 and rows[seq]["intent"]==intent and "proof" not in rows[seq],"request_scope")
        if "request" in rows[seq]:
            require(rows[seq]["request"]=={"intent_sha256":digest(intent)},"request_pin")
            return False
        rec={"intent_sha256":digest(intent)}
        write_once(self._name(seq,"request"),canonical(rec))
        self._rows[seq]["request"]=rec
        return True
    def adopt(self,envelope):
        rows=self.records()
        require(bool(rows),"no_intent")
        seq=len(rows)-1
        require("proof" not in rows[seq],"proof_already_recorded")
        i=rows[seq]["intent"]
        v=check_statement(self.plan,i,verify_signature(self.plan,envelope,self.pubkey))
        if "ack" in rows[seq]:require(rows[seq]["ack"]["version_id"]==v["version_id"],"ack_conflict")
        write_once(self._name(seq,"proof"),canonical(envelope))
        self._rows[seq]["proof"]=envelope
        return v
    def closure_ready(self,coverage):
        require(self.plan.mode=="full_snapshot_fixture","partial_requires_partial_marker")
        rows=self.records()
        require(bool(rows) and all("proof" in x and x["intent"]["kind"]=="shard" for x in rows.values()),
                "incomplete")
        # Must be called only after packer SOURCE-CLOSURE function has re-inventoried
        # exact unchanged source and compared deterministic planned receipts.
        verify_coverage(self.plan,coverage,[rows[i]["intent"]["packer"] for i in sorted(rows)])
        manifest={"schema":1,"plan":self.plan.id,"coverage":coverage,"baseline":self.plan.p["baseline"],
                  "shards":[{"intent":rows[i]["intent"],"proof":rows[i]["proof"]} for i in sorted(rows)]}
        # Store only digest/size of plaintext manifest. Caller encrypts manifest
        # in memory with separately pinned metadata custody cert before PUT.
        require(len(canonical(manifest))<=4*1024*1024,"closure_manifest_cap")
        ready={"manifest_sha256":digest(manifest),"manifest_bytes":len(canonical(manifest))}
        path=os.path.join(self.path,"closure-ready.json")
        if os.path.exists(path):require(exact_json(path)==ready,"closure_ready_drift")
        else:write_once(path,canonical(ready))
        return manifest
    def partial_ready(self,coverage):
        require(self.plan.mode=="partial_partition","partial_plan_required")
        rows=self.records()
        require(bool(rows) and all("proof" in x and x["intent"]["kind"]=="shard" for x in rows.values()),"partial_pending")
        verify_partial(self.plan,coverage,[rows[i]["intent"]["packer"] for i in sorted(rows)])
        manifest={"schema":1,"status":"PARTIAL","global_complete":False,"plan":self.plan.id,
                  "coverage":coverage,"baseline":self.plan.p["baseline"],
                  "shards":[{"intent":rows[i]["intent"],"proof":rows[i]["proof"]} for i in sorted(rows)]}
        require(len(canonical(manifest))<=4*1024*1024,"manifest_cap")
        ready={"manifest_sha256":digest(manifest),"manifest_bytes":len(canonical(manifest))}
        path=os.path.join(self.path,"closure-ready.json")
        if os.path.exists(path):require(exact_json(path)==ready,"closure_ready_drift")
        else:write_once(path,canonical(ready))
        return manifest
    def status(self):
        rows=self.records()
        return {"shards":sum(x["intent"]["kind"]=="shard" for x in rows.values()),
                "verified":sum("proof" in x for x in rows.values()),
                "pending":sum("proof" not in x for x in rows.values()),
                "reserved_bytes":sum(x["intent"]["transport"]["bytes"] for x in rows.values()),
                "closure_uploaded_verified":bool(rows) and rows[len(rows)-1]["intent"]["kind"]=="closure" and "proof" in rows[len(rows)-1],
                "cost_micro":self.plan.budget(sum(x["intent"]["transport"]["bytes"] for x in rows.values()))}


def independent_closure(plan, intents_and_proofs, reader, pubkey, decrypted_manifest):
    """Reader checks entire remote prefix exactly against signed proof set.
    No GET repetition; per-version full GET proofs were created independently.
    """
    require(reader.role=="reader","reader_only")
    require(len(intents_and_proofs)>=2,"closure_empty")
    require([x["intent"]["sequence"] for x in intents_and_proofs]==list(range(len(intents_and_proofs))) and
            all(x["intent"]["kind"]=="shard" for x in intents_and_proofs[:-1]) and
            intents_and_proofs[-1]["intent"]["kind"]=="closure","closure_order")
    # Independent custodian must obtain decrypted_manifest only after authenticating
    # exact closure ciphertext and verifying its version-specific receipt.
    require(decrypted_manifest["schema"]==1 and decrypted_manifest["plan"]==plan.id and
            decrypted_manifest["shards"]==intents_and_proofs[:-1] and decrypted_manifest["baseline"]==plan.p["baseline"],"manifest_binding")
    coverage=decrypted_manifest["coverage"]
    if plan.mode=="partial_partition":
        require(decrypted_manifest.get("status")=="PARTIAL" and decrypted_manifest.get("global_complete") is False,"partial_marker")
        verify_partial(plan,coverage,[x["intent"]["packer"] for x in intents_and_proofs[:-1]])
    else:verify_coverage(plan,coverage,[x["intent"]["packer"] for x in intents_and_proofs[:-1]])
    require(digest(decrypted_manifest)==intents_and_proofs[-1]["intent"]["packer"]["manifest_sha256"],"closure_manifest_digest")
    expected={b["receipt"]["key"]:({"transport":b["receipt"]},{"version_id":b["version_id"]}) for b in plan.p["baseline"]}
    for entry in intents_and_proofs:
        i=entry["intent"]
        p=check_statement(plan,i,verify_signature(plan,entry["proof"],pubkey))
        key=i["transport"]["key"]
        require(key not in expected,"duplicate_object")
        expected[key]=(i,p)
    remote=reader.versions(plan.scope.prefix,cap=10000)
    require(len(remote)==len(expected),"closure_count")
    seen=set()
    for row in remote:
        key=row.get("fileName")
        require(key in expected and key not in seen,"closure_unknown_or_duplicate")
        i,p=expected[key]
        require(reader._match(row,i["transport"],retention=True)==p["version_id"],"closure_version")
        seen.add(key)
    require(seen==set(expected),"closure_missing")
    return {"versions":len(seen),"bytes":sum(x[0]["transport"]["bytes"] for x in expected.values()),"status":"PARTIAL" if plan.mode=="partial_partition" else "VERIFIED_FIXTURE","global_complete":False}

class ReaderJournal:
    """Independent host only. Reserve one full GET per immutable source intent;
    timeout leaves proof missing, never re-read automatically. A completed
    proof is returned from durable storage without repeating the GET.
    """
    def __init__(self,path,plan,public_key,private_key):
        private_dir(path);self.path=path;self.plan=plan;self.pub=public_key;self.priv=private_key
        self.fd=os.open(os.path.join(path,"lock"),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        st=os.fstat(self.fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1,"reader_lock")
        try: fcntl.flock(self.fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError:
            os.close(self.fd);raise Hold("reader_locked")
        p=os.path.join(path,"plan.json")
        if not os.path.exists(p):write_once(p,canonical(plan.p))
        require(exact_json(p)==plan.p,"reader_plan")
        self.total=0;self.seen=set()
        items={}
        for name in os.listdir(self.path):
            if name in ("plan.json","lock"):continue
            z=re.fullmatch(r"([0-9]{8})\.(verify-intent|verified)",name)
            require(z is not None,"reader_unknown_entry")
            items.setdefault(int(z.group(1)),{})[z.group(2)]=exact_json(os.path.join(self.path,name))
        require(sorted(items)==list(range(len(items))),"reader_sequence_gap")
        for j in sorted(items):
            x=items[j];require("verify-intent" in x,"reader_orphan")
            old=x["verify-intent"];require(old["sequence"]==j,"reader_sequence")
            self.total+=old["transport"]["bytes"]
            if "verified" in x:
                check_statement(self.plan,old,verify_signature(self.plan,x["verified"],self.pub));self.seen.add(j)
            else:require(j==len(items)-1,"reader_pending_no_repeat")
        self.plan.budget(self.total)
    def close(self):os.close(self.fd)
    def has_attempt(self,intent):
        require(intent["plan"]==self.plan.id and type(intent["sequence"]) is int and 0<=intent["sequence"]<100000,"reader_plan")
        return os.path.exists(os.path.join(self.path,"%08d.verify-intent"%intent["sequence"]))
    def lookup_only(self,intent):
        require(intent["plan"]==self.plan.id and type(intent["sequence"]) is int and 0<=intent["sequence"]<100000,"reader_plan")
        base=os.path.join(self.path,"%08d"%intent["sequence"])
        i=base+".verify-intent";p=base+".verified"
        require(os.path.exists(i) and os.path.exists(p) and exact_json(i)==intent,"reader_pending_no_repeat")
        envelope=exact_json(p)
        check_statement(self.plan,intent,verify_signature(self.plan,envelope,self.pub))
        return envelope
    def prove_once(self,intent,reader,restore_sink=None):
        require(reader.role=="reader" and intent["plan"]==self.plan.id,"reader_plan")
        seq=intent["sequence"];require(type(seq) is int and 0<=seq<100000,"sequence")
        base=os.path.join(self.path,"%08d"%seq)
        i=base+".verify-intent";p=base+".verified"
        if os.path.exists(i):
            require(exact_json(i)==intent,"reader_intent_mismatch")
            require(os.path.exists(p) and restore_sink is None,"reader_pending_no_repeat")
            envelope=exact_json(p)
            check_statement(self.plan,intent,verify_signature(self.plan,envelope,self.pub))
            return envelope
        require(self.seen==set(range(seq)),"reader_sequence_gap")
        self.plan.budget(self.total+intent["transport"]["bytes"])
        write_once(i,canonical(intent))
        self.total+=intent["transport"]["bytes"]
        envelope=independent_prove(self.plan,intent,reader,self.priv,restore_sink=restore_sink)
        check_statement(self.plan,intent,verify_signature(self.plan,envelope,self.pub))
        write_once(p,canonical(envelope))
        self.seen.add(seq)
        return envelope
