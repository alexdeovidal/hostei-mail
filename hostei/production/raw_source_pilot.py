"""Bounded selected-partition pilot orchestrator library.
No default CLI, no real credential or source path. A separate reviewed
systemd launcher supplies approved config, exact health gate and credential.
"""
import hashlib
import os
from raw_b2_transport import Hold,require,hash_file
from raw_shard_journal import canonical,digest,exact_json,write_once,transport_receipt
from raw_selected_partition import export_selected
import raw_mail_backup_lab as packer


def local_receipt(plan,metadata,path,gate):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as f:
        n,sha,sha1=hash_file(f,gate)
    require(n==metadata["stored_bytes"] and sha==metadata["sha256"],"ciphertext_pin")
    return transport_receipt(plan,n,sha,sha1)


class Pilot:
    def __init__(self,plan,journal,writer_factory,proof_client,health_guard,
                 gate_factory,source,index,spool,data_cert,data_pin,meta_cert,meta_pin):
        require(plan.mode=="partial_partition" and data_pin!=meta_pin,"pilot_plan")
        self.plan=plan;self.j=journal;self.writer_factory=writer_factory;self.cb=proof_client
        self.health=health_guard;self.gate_factory=gate_factory
        self.source=source;self.index=index;self.spool=spool
        self.data_cert=data_cert;self.data_pin=data_pin
        self.meta_cert=meta_cert;self.meta_pin=meta_pin

    def _health(self):
        require(self.health() is True,"source_health")

    def _proof(self,intent):
        # This marker is durable BEFORE external callback. After crash/timeout,
        # only read status; never invoke a second GET if first is uncertain.
        first=self.j.mark_proof_request(intent)
        if first:
            try:proof=self.cb.request_once(intent)
            except Hold as e:
                if str(e)!="callback_transport_uncertain":raise
                proof=self.cb.reconcile_status_once(intent)
        else:proof=self.cb.reconcile_status_once(intent)
        return self.j.adopt(proof)

    def _pending(self):
        rows=self.j.records()
        if rows and "proof" not in rows[len(rows)-1]:
            self._proof(rows[len(rows)-1]["intent"])

    def _put(self,meta,kind):
        self._health()
        path=os.path.join(self.spool,meta["name"])
        tr=local_receipt(self.plan,meta,path,self.gate_factory())
        writer=self.writer_factory()
        require(writer.role=="writer","writer_only")
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        with os.fdopen(fd,"rb") as f:
            try:i=self.j.send_new(meta,tr,writer,f,kind=kind)
            except Exception:
                # No retry. If durable intent exists, only independently verify
                # exact version; absence leaves HOLD permanently until review.
                rows=self.j.records()
                require(bool(rows) and rows[len(rows)-1]["intent"]["transport"]==tr and
                        "proof" not in rows[len(rows)-1],"no_retry")
                i=rows[len(rows)-1]["intent"]
        self._proof(i)

    def run(self):
        self._health()
        writer=self.writer_factory();self.j.bind_writer(writer)
        self._pending()
        rows=self.j.records()
        prepared=os.path.join(self.spool,"pilot-prepared.json")
        if not os.path.exists(prepared):
            require(not rows,"prepared_missing")
            self._health()
            meta,coverage=export_selected(self.source,self.index,self.plan.p["snapshot"],self.spool,self.data_cert,self.data_pin)
            write_once(prepared,canonical({"packer":meta,"coverage":coverage}))
        result=exact_json(prepared)
        self._health()
        if not self.j.records():
            self._put(result["packer"],"shard")
        rows=self.j.records()
        require(rows[0]["intent"]["packer"]==result["packer"] and "proof" in rows[0],"pilot_data_proof")
        if len(rows)==1:
            manifest=self.j.partial_ready(result["coverage"])
            cp=os.path.join(self.spool,"closure-prepared.json")
            if not os.path.exists(cp):
                mr=packer.seal_manifest_bytes(canonical(manifest),self.spool,self.plan.p["snapshot"],self.meta_cert,self.meta_pin,self.data_pin)
                mr["manifest_sha256"]=digest(manifest)
                write_once(cp,canonical(mr))
            mr=exact_json(cp)
            require(mr["manifest_sha256"]==digest(manifest),"closure_pin")
            self._put(mr,"closure")
        status=self.j.status()
        require(status["pending"]==0 and status["closure_uploaded_verified"] and status["shards"]==1,"partial_not_closed")
        # Independent custodian must decrypt and close exact prefix before
        # classifying this as recoverable PARTIAL. Never global COMPLETE.
        return {"status":"PARTIAL_UPLOADED_VERIFIED","global_complete":False,
                "proofs":status["verified"],"reserved_bytes":status["reserved_bytes"]}
