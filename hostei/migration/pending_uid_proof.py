"""Synthetic-only, read-only pending receipt proof contract.
No server connector, credentials, APPEND, DB write or retry decisions. Input
must come from a separately scoped complete UID inventory and exact body hashes
for pending ACKs/unknown UIDs. A missing/mismatched proof stays unresolved.
"""
import collections,json,re
from receipt_v2 import key as stable_id
from source_stream_contract import require
HEX=r"[a-f0-9]{64}"
ID=r"[A-Za-z0-9_-]{1,128}"
def entry_shape(e):
    require(type(e)==dict and set(e)=={"accountId","ref","mailboxId","sha256","size","receivedAt","keywords"},"entry shape")
    require(re.fullmatch(ID,e["accountId"]) and re.fullmatch(ID,e["mailboxId"]) and re.fullmatch(HEX,e["ref"]) and re.fullmatch(HEX,e["sha256"]),"entry identity")
    require(type(e["size"]) is int and 0<e["size"]<=50_000_000,"entry size")
    require(type(e["receivedAt"]) is str and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ",e["receivedAt"]),"entry date")
    require(type(e["keywords"]) is dict and all(type(k) is str and k==k.lower() and v is True for k,v in e["keywords"].items()),"keywords")
def signature(e):
    return (e["accountId"],e["mailboxId"],e["size"],e["receivedAt"],json.dumps(e["keywords"],sort_keys=True,separators=(",",":")),e["sha256"])
def metadata_match(a,b):
    return all(a[k]==b[k] for k in ("accountId","mailboxId","size","receivedAt","keywords"))
def proof(e,row,kind):
    return {"accountId":e["accountId"],"ref":e["ref"],"destinationId":stable_id(e["accountId"],e["mailboxId"],row["uidvalidity"],row["uid"]),"sha256":e["sha256"],"size":e["size"],"receiptType":"imap-uid-v2","mailboxId":e["mailboxId"],"uidvalidity":row["uidvalidity"],"uid":row["uid"],"receivedAt":e["receivedAt"],"keywords":e["keywords"],"proof":kind}

def reconcile(expected,ledger,inventory,manifest):
    require(0<len(expected)<=10000 and 0<len(ledger)<=1000000 and len(inventory)<=1000000,"bounds")
    scope=set();wanted={}
    for e in expected:
        entry_shape(e);ident=(e["accountId"],e["ref"]);require(ident not in wanted,"duplicate source ref");wanted[ident]=e;scope.add(e["accountId"])
    require(1<=len(scope)<=2,"account scope")
    boxes={}
    for m in manifest:
        require(set(m)=={"accountId","mailboxId","uidvalidity","totalEmails","complete"} and m["accountId"] in scope and m["complete"] is True,"complete inventory proof")
        k=(m["accountId"],m["mailboxId"]);require(k not in boxes and type(m["totalEmails"]) is int and 0<=m["totalEmails"]<=1000000,"manifest count")
        stable_id(*k,m["uidvalidity"],"1");boxes[k]=(m["uidvalidity"],m["totalEmails"])
    require(boxes and {a for a,_ in boxes}==scope,"manifest scope")
    actual={};counts=collections.Counter()
    for row in inventory:
        require(set(row)=={"accountId","mailboxId","uidvalidity","uid","sha256","size","receivedAt","keywords"},"inventory shape")
        ident=(row["accountId"],row["mailboxId"],row["uidvalidity"],row["uid"])
        stable_id(*ident);require(ident not in actual and ident[:2] in boxes and boxes[ident[:2]][0]==ident[2],"UIDVALIDITY/identity")
        require(row["sha256"] is None or re.fullmatch(HEX,row["sha256"]),"hash")
        actual[ident]=row;counts[ident[:2]]+=1
    require(all(counts[k]==v[1] for k,v in boxes.items()),"inventory count mismatch")
    known={};unacked={};acked={};seen=set()
    for l in ledger:
        require(set(l)=={"entry","state","destinationId","uidvalidity","uid"},"ledger shape")
        e=l["entry"];entry_shape(e);r=(e["accountId"],e["ref"]);require(r not in seen and e["accountId"] in scope and (e["accountId"],e["mailboxId"]) in boxes,"ledger scope/duplicate")
        seen.add(r);require(l["state"] in ("verified","pending"),"ledger state")
        if r in wanted:require(wanted[r]==e,"source/target metadata mismatch")
        else:require(l["state"]=="verified","untracked pending")
        uv,u=l["uidvalidity"],l["uid"]
        if uv is not None or u is not None:
            require(uv is not None and u is not None,"half receipt")
            k=(e["accountId"],e["mailboxId"],uv,u);rid=stable_id(*k)
            require(k not in known and k in actual and metadata_match(e,actual[k]),"stale or duplicate known UID")
            known[k]=e
            if l["state"]=="verified":require(l["destinationId"]==rid,"inconsistent verified ID")
            else:require(l["destinationId"] is None,"pending destination ID")
            if r in wanted:
                require(actual[k]["sha256"]==e["sha256"],"missing or wrong pending ACK body proof")
                acked[r]=proof(e,actual[k],"durable-ack-"+l["state"])
        else:
            require(r in wanted and l["state"]=="pending" and l["destinationId"] is None,"missing known ACK")
            unacked[r]=e
    require(set(wanted)==set(acked)|set(unacked),"missing pending ledger entry")
    candidates=collections.defaultdict(list);unknown=collections.defaultdict(list)
    for r,e in unacked.items():candidates[signature(e)].append(e)
    for k,row in actual.items():
        if k not in known:
            require(row["sha256"] is not None,"unknown UID needs raw hash")
            unknown[signature(row)].append(row)
    require(set(unknown)<=set(candidates),"unattributed unknown UID")
    results=dict(acked)
    for s,rows in unknown.items():
        es=candidates[s];require(len(rows)<=len(es),"unknown multiplicity exceeds source")
        # If only part of an identical-copy group arrived, keep every member
        # validation-only; never guess the specific source identity for retry.
        if len(rows)!=len(es):continue
        for e,row in zip(sorted(es,key=lambda x:x["ref"]),sorted(rows,key=lambda x:(int(x["uidvalidity"]),int(x["uid"])))):
            r=(e["accountId"],e["ref"]);results[r]=proof(e,row,"exhaustive-unique-multiset")
    unresolved=sorted(set(wanted)-set(results))
    require(len(results)+len(unresolved)==len(wanted),"proof accounting")
    return {"proofs":[results[k] for k in sorted(results)],"unresolved":[{"accountId":a,"ref":r} for a,r in unresolved],"retryAuthorized":False,"mode":"validation-only"}
