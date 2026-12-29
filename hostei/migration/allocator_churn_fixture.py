"""Allocator microbenchmark only: synthetic allocations, no mail engine.
Compare baseline, arenas+trim alone, and full candidate mechanisms. Does not
establish protocol/MIME correctness or production capacity. Each run has a
256 MiB cgroup and tries >=10,240 synthetic record allocation lifecycles.
"""
import ctypes,gc,hashlib,os,sys,time,collections
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from pathlib import Path
import gateway_memory as gm
MIB=1024*1024
TARGET=10240
MODE=sys.argv[1] if len(sys.argv)==2 else ""
assert MODE in ("baseline","arenas-trim","full") and os.getenv("HOSTEI_ALLOCATOR_FIXTURE")=="true"
def sizes(start,limit):
    out=[];total=0
    for k in range(start,start+min(limit,128)):
        n=8*MIB if k%127==0 else 3*MIB if k%53==0 else MIB if k%20==0 else 256*1024 if k%5==0 else 32*1024
        if total+n>30*MIB:break
        out.append((k,n));total+=n
    return out
def raw(k,n):
    # Same deterministic bytes per synthetic record; no user content.
    byte=bytes([k%251])
    if MODE=="full":
        data=bytearray(n);offset=0
        while offset<n:
            count=min(MIB,n-offset);data[offset:offset+count]=byte*count;offset+=count
    else:
        data=bytearray();remaining=n
        while remaining:
            count=min(MIB,remaining);data.extend(byte*count);remaining-=count
    return data
def digest(k,n):
    h=hashlib.sha256();remaining=n;byte=bytes([k%251])
    while remaining:
        count=min(MIB,remaining);h.update(byte*count);remaining-=count
    return h.hexdigest()
def trim():
    if MODE=="full":gm.release_allocator()
    elif MODE=="arenas-trim":
        gc.collect();libc=ctypes.CDLL(None);libc.malloc_trim(0)
def envelope(items):
    if MODE=="full":gm.admit_envelope(sum(n for _,n in items))
    payload=[raw(k,n) for k,n in items];meta=[(k,n,hashlib.sha256(d).hexdigest()) for (k,n),d in zip(items,payload)]
    def append_sim(i):
        return hashlib.sha256(payload[i]).hexdigest()==meta[i][2]
    with ThreadPoolExecutor(max_workers=8) as pool:
        for start in range(0,len(items),8):
            js=list(range(start,min(start+8,len(items))))
            assert all(pool.map(append_sim,js))
            if MODE=="full":
                # Simulated ACK only; real production gate tested separately.
                for i in js:payload[i]=None
        batches=[];batch=[];size=0
        for e in meta:
            if batch and (len(batch)>=8 or size+e[1]>8*MIB):
                batches.append(batch);batch=[];size=0
            batch.append(e);size+=e[1]
        if batch:batches.append(batch)
        def readback(batch):
            reservation=gm.readback_reservation(sum(e[1] for e in batch)) if MODE=="full" else nullcontext()
            with reservation:
                # Simulated IMAP bytes literals held together by one FETCH set.
                literals=[bytes([k%251])*n for k,n,_ in batch]
                assert all(hashlib.sha256(d).hexdigest()==e[2] for d,e in zip(literals,batch))
                time.sleep(.002)
        for idx in range(0,len(batches),4):list(pool.map(readback,batches[idx:idx+4]))
    assert all(n>0 for _,n,_ in meta)
    return len(items)
def wrapped(items):
    try:return envelope(items)
    finally:trim()
def stat():
    base=Path("/sys/fs/cgroup");current=int((base/"memory.current").read_text());peak=int((base/"memory.peak").read_text()) if (base/"memory.peak").exists() else current
    events={k:int(v) for k,v in (line.split() for line in (base/"memory.events").read_text().splitlines())}
    return current,peak,events
def main():
    assert int(Path("/sys/fs/cgroup/memory.max").read_text())==256*MIB
    total=wave=0;start=time.monotonic();peak=0;initial=stat()[2]
    while total<TARGET:
        a=sizes(total,min(TARGET-total,128));b=sizes(total+len(a),min(TARGET-total-len(a),128))
        with ThreadPoolExecutor(max_workers=2) as pool:
            n=sum(pool.map(wrapped,[x for x in (a,b) if x]))
        assert n==len(a)+len(b) and n>0;total+=n;wave+=1
        current,max_peak,events=stat();peak=max(peak,max_peak)
        if wave%5==0:print("ALLOCATOR_SAMPLE",MODE,total,wave,current,peak,events.get("max"),events.get("oom_kill"),flush=True)
    _,max_peak,events=stat();delta={k:events.get(k,0)-initial.get(k,0) for k in ("max","oom","oom_kill")}
    print("ALLOCATOR_FINAL",MODE,total,wave,round(time.monotonic()-start,3),max_peak,delta,flush=True)
    if MODE=="full":assert total>=TARGET and max_peak<=220*MIB and all(v==0 for v in delta.values()),"allocator candidate pressure"
if __name__=="__main__":main()
