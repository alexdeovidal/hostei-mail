"""Controller-only independent PARTIAL marker closure, no second object GET."""
import hashlib
import json
import os
from raw_b2_transport import require
from raw_shard_journal import canonical, exact_json, private_dir, read_private, independent_closure, write_once
import raw_mail_backup_lab as packer


def close_partial(plan,reader,reader_journal,closure_directory,signing_pub,metadata_cert_pin,data_cert_pin,metadata_key,outdir):
    require(plan.mode=="partial_partition" and reader.role=="reader","partial_reader")
    private_dir(reader_journal);private_dir(closure_directory);private_dir(outdir)
    items=[]
    for seq in (0,1):
        stem=os.path.join(reader_journal,"%08d"%seq)
        i=exact_json(stem+".verify-intent")
        p=exact_json(stem+".verified")
        require(i["sequence"]==seq,"sequence")
        items.append({"intent":i,"proof":p})
    allowed={"plan.json","lock","00000000.verify-intent","00000000.verified","00000001.verify-intent","00000001.verified"}
    require(set(os.listdir(reader_journal))==allowed,"unexpected_reader_journal")
    i=items[-1]["intent"]
    require(i["kind"]=="closure","closure_kind")
    receipt={k:v for k,v in i["packer"].items() if k!="manifest_sha256"}
    raw=packer.open_manifest_bytes(closure_directory,receipt,plan.p["snapshot"],metadata_cert_pin,data_cert_pin,metadata_key)
    manifest=json.loads(raw.decode("ascii"))
    require(canonical(manifest)==raw,"manifest_canonical")
    result=independent_closure(plan,items,reader,signing_pub,manifest)
    require(result["status"]=="PARTIAL" and result["global_complete"] is False,"partial_only")
    evidence={"schema":1,"plan_sha256":plan.id,"manifest_sha256":hashlib.sha256(raw).hexdigest(),"proofs":2,"versions":result["versions"],"bytes":result["bytes"],"status":"PARTIAL","global_complete":False}
    output=os.path.join(outdir,"independent-partial.json")
    if os.path.exists(output):require(exact_json(output)==evidence,"closure_evidence_drift")
    else:write_once(output,canonical(evidence))
    return evidence
