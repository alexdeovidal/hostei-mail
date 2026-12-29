"""Generic local account binding for isolated migration staging. No CLI, no credentials,
no discovery beyond exact caller-supplied account IDs. Synthetic qualification required.
Stalwart stores Account.name as local-part; domainId is authoritative.
"""
import hashlib,re
from source_stream_contract import require

def binding(api,account_id,source_digest,account_digest,domain):
    require(type(account_id)==str and re.fullmatch(r"[A-Za-z0-9_-]{1,128}",account_id),"account ID")
    require(all(type(x)==str and re.fullmatch(r"[0-9a-f]{64}",x) for x in (source_digest,account_digest)),"full private digests")
    require(hashlib.sha256(account_id.encode()).hexdigest()==account_digest,"exact account id binding")
    require(type(domain)==str and re.fullmatch(r"[a-z0-9.-]{1,253}",domain) and "." in domain,"approved domain")
    v=api("x:Account/get",{"ids":[account_id],"properties":["id","name","domainId"]})
    require(type(v)==dict and not v.get("notFound") and len(v.get("list",[]))==1,"account get")
    a=v["list"][0]
    require(set(a)=={"id","name","domainId"} and a["id"]==account_id,"account identity")
    n=a["name"];d=a["domainId"]
    require(type(n)==str and re.fullmatch(r"[a-z0-9_.+-]{1,128}",n) and hashlib.sha256(n.encode()).hexdigest()==source_digest,"source local part")
    require(type(d)==str and re.fullmatch(r"[A-Za-z0-9_-]{1,128}",d),"domain ID")
    v=api("x:Domain/get",{"ids":[d],"properties":["id","name"]})
    require(type(v)==dict and not v.get("notFound") and len(v.get("list",[]))==1,"domain get")
    require(v["list"]==[{"id":d,"name":domain}],"exact authoritative domain")
    return n+"@"+domain
