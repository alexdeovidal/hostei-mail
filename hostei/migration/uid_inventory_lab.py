"""Generate bounded metadata-only UID inventory via read-only IMAP.
Synthetic lab only; no endpoint or credential input, no live access.
Caller owns exclusive account lock and passes already-scoped TLS session.
"""
import os,hashlib,datetime,imaplib,re
from local_imap_append import require,fixture_rate_wait

def parse(h):
    u=re.search(rb"(?:^|[ (])UID (\d+)(?:[ )]|$)",h)
    sz=re.search(rb"(?:^|[ (])RFC822\.SIZE (\d+)(?:[ )]|$)",h)
    dt=re.search(rb'INTERNALDATE "([^"]+)"',h)
    require(u and sz and dt)
    uid=int(u.group(1));size=int(sz.group(1));require(0<uid<=4294967295 and 0<size<=50_000_000)
    stamp=datetime.datetime.strptime(dt.group(1).decode("ascii").strip(),"%d-%b-%Y %H:%M:%S %z").astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    mapping={"\\seen":"$seen","\\answered":"$answered","\\flagged":"$flagged","\\draft":"$draft"};kw={}
    for raw in imaplib.ParseFlags(h):
        k=raw.decode("ascii").lower()
        if k in ("\\recent","$hasattachment","$hasnoattachment"):continue
        require(k in mapping or not k.startswith("\\"))
        kw[mapping.get(k,k)]=True
    return uid,size,stamp,kw

def state(i,path):
    fixture_rate_wait(i._fixture_aid,i._fixture_expires)
    t,counts=i.select(i._quote(path),readonly=True);require(t=="OK" and len(counts)==1)
    count=int(counts[0]);require(0<=count<=1_000_000)
    uvs=i.response("UIDVALIDITY")[1];nexts=i.response("UIDNEXT")[1]
    require(len(uvs)==len(nexts)==1)
    uv=int(uvs[0]);nxt=int(nexts[0]);require(0<uv<=4294967295 and 0<nxt<=10_000_000)
    return count,uv,nxt

def folder(i,account,boxid,path,operator_scope=None):
    if operator_scope is None:require(os.getenv("HOSTEI_SYNTHETIC_FIXTURE")=="true")
    else:
        import time
        require(set(operator_scope)=={"accountId","mailboxId","readOnly","expires"} and operator_scope["accountId"]==account and operator_scope["mailboxId"]==boxid and operator_scope["readOnly"] is True and time.time()<operator_scope["expires"] and i._fixture_aid==account)
    first=state(i,path);count,uv,nxt=first;seen=0
    # UID range bounded to 256 identities, no SEARCH or broad FETCH.
    for start in range(1,nxt,256):
        end=min(start+255,nxt-1)
        fixture_rate_wait(i._fixture_aid,i._fixture_expires)
        t,rows=i.uid("FETCH",f"{start}:{end}","(UID FLAGS INTERNALDATE RFC822.SIZE)")
        require(t=="OK")
        metadata={}
        for row in rows:
            if row is None:continue
            require(isinstance(row,bytes) and len(row)<=8192)
            uid,size,when,kw=parse(row)
            require(start<=uid<=end and uid not in metadata)
            metadata[uid]=(size,when,kw)
        groups=[];sub=[];size=0
        for uid,value in metadata.items():
            if sub and (len(sub)>=8 or size+value[0]>8*1024*1024):
                groups.append(sub);sub=[];size=0
            sub.append(uid);size+=value[0]
        if sub:groups.append(sub)
        for uids in groups:
            fixture_rate_wait(i._fixture_aid,i._fixture_expires)
            t,rows=i.uid("FETCH",",".join(map(str,uids)),"(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[])")
            require(t=="OK")
            literals=[]
            for row in rows:
                if isinstance(row,tuple):
                    require(len(row)==2 and isinstance(row[0],bytes) and isinstance(row[1],bytes))
                    literals.append([row[0],row[1]])
                elif isinstance(row,bytes):
                    require(literals and len(row)<=4096);literals[-1][0]+=b" "+row
                else:require(row is None)
            require(len(literals)==len(uids))
            found=set()
            for h,raw in literals:
                uid,n,when,kw=parse(h)
                require(uid in uids and uid not in found and metadata[uid]==(n,when,kw) and n==len(raw));found.add(uid);seen+=1
                # Only metadata crosses this generator; MIME never returned.
                yield {"accountId":account,"mailboxId":boxid,"uidvalidity":str(uv),"uid":str(uid),"sha256":hashlib.sha256(raw).hexdigest(),"size":n,"receivedAt":when,"keywords":kw}
            require(found==set(uids))
    require(seen==count and state(i,path)==first)
