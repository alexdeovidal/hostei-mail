"""Synthetic-only folder fidelity planner for Dovecot -> Stalwart.
No credentials, network, server, actual mailbox or mutation. A caller must
supply declared source encoding and explicit namespace special_use metadata.
A plan is never permission to rename/create/delete any live mailbox.
"""
import base64,re,collections
from local_imap_append import modified_utf7

ROLES={"inbox","sent","drafts","trash","junk","archive"}
class Rejected(ValueError):pass
def require(ok,msg):
    if not ok:raise Rejected(msg)

def decode_component(raw,encoding):
    require(type(raw)==str and raw and len(raw)<=1024,"component")
    require(encoding in ("imap-modified-utf7","utf8"),"declare verified on-disk encoding")
    if encoding=="imap-modified-utf7":
        def decode(m):
            part=m.group(1)
            if not part:return "&"
            part=part.replace(",","/")
            try:return base64.b64decode(part+"="*((-len(part))%4),validate=True).decode("utf-16be")
            except (UnicodeError,ValueError):raise Rejected("invalid modified UTF-7")
        name=re.sub(r"&([A-Za-z0-9+,]*)-",decode,raw)
        require(modified_utf7(name)==raw,"noncanonical modified UTF-7")
    else:name=raw
    require(name and name not in (".","..") and "/" not in name and not any(ord(c)<32 or ord(c)==127 for c in name),"invalid component")
    return name

def source_nodes(rows,encoding):
    """Source rows are logical Dovecot components, not guessed from display names.
    Inbox is the only mandatory subscription synthesized here; other roles
    must come from exact source namespace and subscription evidence.
    """
    require(type(rows)==list and 0<len(rows)<=500,"source bounds")
    result={}
    for r in rows:
        require(set(r)=={"path","role","subscribed","structural"},"source shape")
        require(type(r["path"])==list and 0<len(r["path"])<=128,"depth")
        path=tuple(decode_component(x,encoding) for x in r["path"])
        require(path not in result and r["role"] in ROLES|{None},"duplicate path/role")
        require(type(r["subscribed"])==bool and type(r["structural"])==bool,"source flag")
        require(r["role"] is None or len(path)==1,"special-use root")
        result[path]={"role":r["role"],"subscribed":r["subscribed"] or r["role"]=="inbox","structural":r["structural"]}
    require(sum(n["role"]=="inbox" for n in result.values())==1,"one inbox")
    roles=[n["role"] for n in result.values() if n["role"]]
    require(len(roles)==len(set(roles)),"duplicate special-use role")
    require(all(len(p)==1 or p[:-1] in result for p in result),"explicit parent required")
    return result

def plan(rows,encoding,destination,mode="native-role"):
    """Return metadata only. Native-role may use existing target labels.
    Preserve-name proposes renames of empty role folders, NEVER executes them.
    """
    require(mode in ("native-role","preserve-name"),"mode")
    src=source_nodes(rows,encoding)
    require(type(destination)==list and 0<len(destination)<=500,"destination bounds")
    defaults={};ids=set()
    for d in destination:
        require(set(d)=={"id","name","role","totalEmails","isSubscribed"},"destination shape")
        require(type(d["id"])==str and d["id"] and d["id"] not in ids,"destination id")
        require(d["role"] in ROLES and d["role"] not in defaults,"unique existing default role")
        require(type(d["totalEmails"])==int and d["totalEmails"]>=0 and type(d["isSubscribed"])==bool,"destination state")
        decode_component(d["name"],"utf8");ids.add(d["id"]);defaults[d["role"]]=d
    require("inbox" in defaults,"destination inbox")
    collisions=[];renames=[];mapping=[];target_paths={};occupied=collections.defaultdict(list);used=set()
    for sp,n in sorted(src.items(),key=lambda x:(len(x[0]),x[0])):
        role=n["role"];default=defaults.get(role);name=sp[-1]
        if default:
            used.add(default["id"])
            if mode=="native-role" or role=="inbox":name=default["name"]
            elif default["name"]!=name:
                require(default["totalEmails"]==0,"never rename nonempty default")
                renames.append({"id":default["id"],"from":default["name"],"to":name,"requiresExplicitApproval":True})
        tp=(target_paths[sp[:-1]] if len(sp)>1 else ())+ (name,)
        target_paths[sp]=tp
        occupied[(tuple(x.casefold() for x in tp[:-1]),tp[-1].casefold())].append(("source",sp))
        mapping.append({"sourcePath":sp,"targetPath":tp,"role":role,"existingId":default["id"] if default else None,"subscribed":n["subscribed"],"structural":n["structural"]})
    extras=[]
    for d in defaults.values():
        if d["id"] not in used:
            occupied[((),d["name"].casefold())].append(("extra",d["id"]))
            extras.append({"id":d["id"],"empty":d["totalEmails"]==0,"subscribed":d["isSubscribed"]})
    for group in occupied.values():
        if len(group)>1:collisions.append(group)
    return {"status":"blockedCollision" if collisions else "needsExplicitEmptyDefaultRenameApproval" if renames else "readyDryRun","mapping":mapping,"collisions":collisions,"renameProposals":renames,"extraDefaults":extras}

def verify_readback(plan_result,rows):
    """Separate result for source folder fidelity and extra subscriptions.
    The caller binds actual IDs to the exact planned target paths first.
    A subscribed empty extra is a discrepancy, not a complete migration.
    """
    require(plan_result["status"]=="readyDryRun","blocked or unapproved plan")
    require(type(rows)==list and len(rows)<=500,"readback bounds")
    actual={}
    for r in rows:
        require(set(r)=={"path","role","id","isSubscribed","totalEmails"},"readback shape")
        p=tuple(r["path"]);require(p not in actual and type(r["isSubscribed"])==bool and type(r["totalEmails"])==int and r["totalEmails"]>=0,"readback state");actual[p]=r
    expected=set()
    for n in plan_result["mapping"]:
        p=tuple(n["targetPath"]);require(p in actual and p not in expected,"missing/duplicate mapped folder")
        q=actual[p];require(q["role"]==n["role"] and q["isSubscribed"]==n["subscribed"],"mapped role/subscription mismatch")
        if n["existingId"] is not None:require(q["id"]==n["existingId"],"identity changed")
        expected.add(p)
    extras=[q for p,q in actual.items() if p not in expected]
    require({q["id"] for q in plan_result["extraDefaults"]}<={q["id"] for q in extras},"existing extra default missing; no deletion")
    require(all(q["totalEmails"]==0 for q in extras),"unmapped nonempty folder")
    return {"mapped":len(expected),"extraEmpty":len(extras),"extraSubscribed":sum(q["isSubscribed"] for q in extras),"completeFolderFidelity":not extras}
