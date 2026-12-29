"""B2 S3-compatible role adapter prototype; no endpoint credentials or CLI.

Production gate: keep writer, source reader and custody proof/backup reader
separate. Use an authenticated proof transport to custody; never instantiate
backup read credentials on production writer. Moto tests only, not real B2.
"""
import base64
import hashlib
import re
import ipaddress
from urllib.parse import urlsplit
from datetime import datetime, timedelta
from contextlib import suppress
from backup_schema2_prototype import (
    GateError, Ref, Item, need, safe_path, opaque_version, digest_bytes, iso, utc,
    MAX_PART, MAX_LOGICAL, scope
)

BUCKET=re.compile(r"[a-z0-9][a-z0-9-]{4,61}[a-z0-9]")

def safe_request(client,method,**kw):
    try:
        result=getattr(client,method)(**kw)
    except Exception:
        # Never surface provider credentials, signed URLs, keys or response bodies.
        raise GateError("s3_request_failed_"+method) from None
    need(isinstance(result,dict) and result.get("ResponseMetadata",{}).get("HTTPStatusCode")==200,
         "s3_status_"+method)
    return result

def validate_client(client,bucket,fixture=False,fixture_endpoint=None):
    need(isinstance(bucket,str) and BUCKET.fullmatch(bucket),"bucket_scope")
    endpoint=client.meta.endpoint_url.rstrip("/")
    if fixture:
        import os
        need(os.environ.get("GITHUB_ACTIONS")=="true" and
             os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted","fixture_runner_required")
        if fixture_endpoint is None:
            need(re.fullmatch(r"http://127\.0\.0\.1:\d+",endpoint),"fixture_loopback_required")
        else:
            # Native fixture containers have --internal bridge and no
            # published ports; expected IP is read from Docker inspect.
            u=urlsplit(endpoint)
            try:
                addr=ipaddress.IPv4Address(u.hostname)
            except Exception:
                raise GateError("fixture_private_endpoint_required") from None
            need(endpoint==fixture_endpoint and u.scheme=="http" and u.port==5000
                 and not u.username and not u.password and not u.path and not u.query
                 and addr in ipaddress.IPv4Network("172.16.0.0/12"),"fixture_private_endpoint_required")
    else:
        need(re.fullmatch(r"https://s3\.[a-z0-9]+(?:-[a-z0-9]+)+\.backblazeb2\.com",endpoint),
             "b2_https_endpoint_required")

def check_key(key,prefix):
    need(safe_path(key) and key.startswith(prefix),"s3_key_scope")

def check_version(version):
    need(opaque_version(version),"s3_exact_version_required")

class S3BackupWriter:
    def __init__(self,client,bucket,installation,fixture=False,fixture_endpoint=None):
        validate_client(client,bucket,fixture,fixture_endpoint)
        # PUT with ambiguous response must not be retried by transport,
        # lest object-version duplicates be created without a receipt.
        config=client.meta.config.retries or {}
        need(config.get("total_max_attempts")==1,"writer_automatic_retries_disabled_required")
        self.client,self.bucket,self.prefix=client,bucket,scope(installation)

    def put_lock(self,key,data,sha256,mode,horizon):
        check_key(key,self.prefix)
        need(isinstance(data,bytes) and 0<len(data)<=MAX_PART and digest_bytes(data)==sha256,"put_bytes_or_digest")
        need(mode in ("COMPLIANCE","GOVERNANCE") and utc(horizon)>datetime.now(tz=utc(horizon).tzinfo),"put_lock")
        md5=base64.b64encode(hashlib.md5(data,usedforsecurity=False).digest()).decode("ascii")
        r=safe_request(self.client,"put_object",Bucket=self.bucket,Key=key,Body=data,
                       ContentLength=len(data),ContentMD5=md5,ObjectLockMode=mode,
                       ObjectLockRetainUntilDate=utc(horizon))
        version=r.get("VersionId");check_version(version)
        # Retention returned here is the requested lock only; independently
        # verify actual version/size/mode/date on authenticated custody path.
        return Ref(key,version,len(data),sha256,mode,horizon)

class S3BackupReader:
    def __init__(self,client,bucket,installation,fixture=False,fixture_endpoint=None):
        validate_client(client,bucket,fixture,fixture_endpoint)
        self.client,self.bucket,self.prefix=client,bucket,scope(installation)
    def prove(self,key,version):
        check_key(key,self.prefix);check_version(version)
        p=safe_request(self.client,"head_object",Bucket=self.bucket,Key=key,VersionId=version)
        need(p.get("VersionId")==version and type(p.get("ContentLength")) is int
             and p["ContentLength"]>0,"head_version_size_mismatch")
        mode,retain=p.get("ObjectLockMode"),p.get("ObjectLockRetainUntilDate")
        if not mode or retain is None:
            fallback=safe_request(self.client,"get_object_retention",Bucket=self.bucket,Key=key,VersionId=version)
            proof=fallback.get("Retention")
            need(isinstance(proof,dict),"retention_proof_missing")
            mode,retain=proof.get("Mode"),proof.get("RetainUntilDate")
        need(mode in ("COMPLIANCE","GOVERNANCE") and isinstance(retain,datetime) and retain.tzinfo is not None,
             "retention_proof_missing")
        return dict(key=key,version=version,size=p["ContentLength"],mode=mode,retain_until=iso(retain))
    def read(self,key,version):
        check_key(key,self.prefix);check_version(version)
        p=safe_request(self.client,"get_object",Bucket=self.bucket,Key=key,VersionId=version)
        stream=p.get("Body")
        if p.get("VersionId")!=version or not stream or type(p.get("ContentLength")) is not int:
            if stream:
                with suppress(Exception):stream.close()
            raise GateError("get_exact_version_or_size")
        return version,stream
    def put_lock(self,*args,**kw):
        raise GateError("recovery_read_only")

class WriterWithCustodyProof:
    """Supply separate authenticated proof proxy; do not pass custody credentials
    on production primary. This prototype does not implement that transport.
    Direct reader object as proof is permitted only in isolated test runner."""
    def __init__(self,writer,proof_transport):
        self.writer,self.proof_transport=writer,proof_transport
    def put_lock(self,*a,**kw): return self.writer.put_lock(*a,**kw)
    def prove(self,key,version): return self.proof_transport.prove(key,version)
    def read(self,*a,**kw): raise GateError("writer_cannot_read_backup")

class S3SourceReader:
    """Read exact version supplied by authoritative snapshot inventory.
    list_stable_latest is only for independently quiesced/isolated fixtures;
    source snapshot-to-blob closure in production remains a separate gate."""
    def __init__(self,client,bucket,prefix="production/",fixture=False,fixture_endpoint=None):
        validate_client(client,bucket,fixture,fixture_endpoint)
        need(prefix=="production/","active_prefix_required")
        self.client,self.bucket,self.prefix=client,bucket,prefix
    def list_stable_latest(self):
        p=safe_request(self.client,"get_bucket_versioning",Bucket=self.bucket)
        need(p.get("Status")=="Enabled","active_versioning_required")
        try:
            paginator=self.client.get_paginator("list_object_versions")
            for page in paginator.paginate(Bucket=self.bucket,Prefix=self.prefix):
                for row in page.get("DeleteMarkers",[]):
                    check_key(row["Key"],self.prefix);check_version(row["VersionId"])
                    need(not row.get("IsLatest"),"unreconciled_latest_delete_marker")
                for row in page.get("Versions",[]):
                    check_key(row["Key"],self.prefix);check_version(row["VersionId"])
                    if row.get("IsLatest"):
                        need(type(row.get("Size")) is int and 0<row["Size"]<=MAX_LOGICAL,"active_blob_size")
                        yield Item("blob",row["Key"],row["VersionId"],row["Size"])
        except GateError:
            raise
        except Exception:
            raise GateError("active_inventory_read_failed") from None
    def prove_exact(self,item):
        """Availability only: this HEAD does not establish no-purge retention."""
        need(item.kind=="blob","active_source_only_opaque_blob")
        check_key(item.key,self.prefix);check_version(item.source_version)
        p=safe_request(self.client,"head_object",Bucket=self.bucket,Key=item.key,VersionId=item.source_version)
        need(p.get("VersionId")==item.source_version and p.get("ContentLength")==item.size,
             "active_exact_version_or_size")
        return True
    def read(self,item):
        need(item.kind=="blob","active_source_only_opaque_blob")
        check_key(item.key,self.prefix);check_version(item.source_version)
        p=safe_request(self.client,"get_object",Bucket=self.bucket,Key=item.key,VersionId=item.source_version)
        stream=p.get("Body")
        if not stream or p.get("VersionId")!=item.source_version or p.get("ContentLength")!=item.size:
            if stream:
                with suppress(Exception):stream.close()
            raise GateError("active_exact_version_or_size")
        return item.source_version,stream
