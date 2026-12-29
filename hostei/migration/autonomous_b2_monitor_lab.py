"""Independent B2 aggregate monitor contract. Caller supplies a strictly scoped
read-only client from protected local custody; no secrets, CLI or network setup.
No object bodies, no write operations, no list-all or other prefix. Lab-only
until wired with the reviewed gateway status writer and deployed separately.
"""
import re,time

class InventoryRejected(RuntimeError):pass
def require(ok):
    if not ok:raise InventoryRejected("inventory rejected")
def count_versions(client,bucket,prefix="production/",ceiling=9000):
    require(isinstance(bucket,str) and re.fullmatch(r"[a-zA-Z0-9._-]{3,63}",bucket) and prefix=="production/" and type(ceiling)==int and 0<ceiling<=9000)
    counts={"versions":0,"deleteMarkers":0,"latest":0};seen=set();latest=set();pages=0;marker={};markers=set()
    while True:
        pages+=1;require(pages<=10)
        page=client.list_object_versions(Bucket=bucket,Prefix=prefix,MaxKeys=1000,**marker);require(type(page)==dict and type(page.get("IsTruncated"))==bool)
        require(sum(len(page.get(field,[])) for field in ("Versions","DeleteMarkers"))<=1000)
        for field,name in (("Versions","versions"),("DeleteMarkers","deleteMarkers")):
            rows=page.get(field,[]);require(type(rows)==list and len(rows)<=1000)
            for row in rows:
                require(type(row)==dict and isinstance(row.get("Key"),str) and row["Key"].startswith(prefix) and row["Key"]!=prefix and isinstance(row.get("VersionId"),str) and row["VersionId"] and row["VersionId"]!="null" and type(row.get("IsLatest"))==bool)
                ident=(row["Key"],row["VersionId"]);require(ident not in seen);seen.add(ident);counts[name]+=1
                require(counts["versions"]+counts["deleteMarkers"]<ceiling)
                if name=="versions":require(type(row.get("Size"))==int and 0<=row["Size"]<=32*1024**2)
                if row["IsLatest"]:
                    require(row["Key"] not in latest);latest.add(row["Key"])
                    if name=="versions":counts["latest"]+=1
        if page["IsTruncated"] is False:break
        key=page.get("NextKeyMarker");version=page.get("NextVersionIdMarker")
        require(isinstance(key,str) and key.startswith(prefix) and isinstance(version,str) and version and version!="null" and (key,version) not in markers and bool(page.get("Versions") or page.get("DeleteMarkers")))
        markers.add((key,version));marker={"KeyMarker":key,"VersionIdMarker":version}
    require(pages>=1)
    return counts

class Monitor:
    """One attempt per scan. Any exception/stale/rollback is sticky; old valid
    file expires even if process dies before publishing failure. Clock in ns.
    Use an independently protected local status directory and the guard's
    atomic root-only publish_status in actual integration.
    """
    def __init__(self,client,bucket,window_id,deadline_ns,publish,clock=time.time_ns):
        require(re.fullmatch(r"[A-Za-z0-9_-]{16,128}",window_id) and type(deadline_ns)==int and deadline_ns>clock())
        self.client=client;self.bucket=bucket;self.window=window_id;self.deadline=deadline_ns;self.publish=publish;self.clock=clock;self.seq=0;self.prev=None;self.finished=None;self.stopped=False
    def sample(self):
        if self.stopped:return False
        start=self.clock();self.seq+=1
        try:
            require(type(start)==int and start<self.deadline and (self.finished is None or start>self.finished))
            count=count_versions(self.client,self.bucket)
            end=self.clock()
            require(type(end)==int and start<=end<self.deadline and end-start<=15_000_000_000)
            require(self.prev is None or count["versions"]>=self.prev["versions"] and count["deleteMarkers"]>=self.prev["deleteMarkers"])
            status={"windowId":self.window,"deadlineNs":self.deadline,"sequence":self.seq,"startedNs":start,"finishedNs":end,"ok":True,**count}
            self.publish(status);self.finished=end;self.prev=count;return True
        except Exception:
            self.stopped=True
            # No retry and no false positive. If failure status cannot be
            # published, the prior successful status expires automatically.
            try:
                end=self.clock();require(type(end)==int and 0<=start<=end<self.deadline)
                self.publish({"windowId":self.window,"deadlineNs":self.deadline,"sequence":self.seq,"startedNs":start,"finishedNs":end,"ok":False,**(self.prev or {"versions":0,"deleteMarkers":0,"latest":0})})
            except Exception:pass
            return False
