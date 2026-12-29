"""Target-local monitor candidate. No default entrypoint, no new keys; the
operator must authorize exact B2 read-only scope and private config hash. Only
list_object_versions is used by Monitor. This module is not installed.
"""
import hashlib,json,re,time,pathlib,os,stat
from envelope_job import private_read
from source_stream_contract import require
from autonomous_b2_monitor_lab import Monitor

def config(path,expected_sha,owner_uid=0):
    require(re.fullmatch(r"[0-9a-f]{64}",expected_sha),"monitor config pin")
    raw=private_read(path,8192);require(hashlib.sha256(raw).hexdigest()==expected_sha,"monitor config changed")
    c=json.loads(raw);require(set(c)=={"windowId","deadlineNs","endpoint","region","bucket","prefix","readerFile","statusDirectory","intervalSeconds"},"monitor config shape")
    require(re.fullmatch(r"[A-Za-z0-9_-]{16,128}",c["windowId"]) and type(c["deadlineNs"])==int and time.time_ns()<c["deadlineNs"]<=time.time_ns()+45*60*10**9,"window deadline")
    require(re.fullmatch(r"[a-z]{2}-[a-z]+-[0-9]{3}",c["region"]) and c["endpoint"]=="https://s3."+c["region"]+".backblazeb2.com","exact provider TLS endpoint")
    require(re.fullmatch(r"[a-zA-Z0-9._-]{3,63}",c["bucket"]) and c["prefix"]=="production/","exact storage scope")
    require(type(c["intervalSeconds"]) in (float,int) and 0.25<=c["intervalSeconds"]<=2,"bounded monitor cadence")
    for k in ("readerFile","statusDirectory"):
        q=pathlib.Path(c[k]);require(q.is_absolute() and q.resolve()==q,"protected path")
    st=pathlib.Path(c["statusDirectory"]).stat();require(stat.S_ISDIR(st.st_mode) and st.st_uid==owner_uid and not st.st_mode&0o022,"root-only status writer")
    return c

def run(path,expected_sha):
    require(os.geteuid()==0,"local root-only monitor")
    c=config(path,expected_sha)
    # Existing scoped reader only. Separate writer/recovery must never be used.
    creds=json.loads(private_read(c["readerFile"],4096));require(set(creds)=={"access_key_id","secret_access_key"} and all(type(x)==str and x for x in creds.values()),"reader schema")
    import boto3
    from botocore.config import Config
    # Explicit TLS verified endpoint; no automatic retry. Stale/failure closes
    # gate. Real provider latency is measured via independent approved reader.
    client=boto3.client("s3",endpoint_url=c["endpoint"],region_name=c["region"],aws_access_key_id=creds["access_key_id"],aws_secret_access_key=creds["secret_access_key"],verify=True,config=Config(connect_timeout=5,read_timeout=5,retries={"total_max_attempts":1},max_pool_connections=1))
    del creds
    # Import exact independently tested atomic publisher from the integrated
    # storage-guard package. Failure to import means fail closed, not fallback.
    from autonomous_storage_guard import publish_status
    m=Monitor(client,c["bucket"],c["windowId"],c["deadlineNs"],lambda status:publish_status(c["statusDirectory"],status))
    samples=0
    while time.time_ns()<c["deadlineNs"]:
        if not m.sample():
            print("STORAGE_MONITOR_STOPPED",samples,flush=True);return False
        samples+=1
        time.sleep(c["intervalSeconds"])
    print("STORAGE_MONITOR_DEADLINE",samples,flush=True);return True
