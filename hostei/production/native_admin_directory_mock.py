"""Verified native Stalwart admin route directory fixture.
No proxying, impersonation, SSO token handoff, network or live URL changes."""
from urllib.parse import urlsplit
import hmac
import hashlib
import json
import re
from datetime import datetime,timezone,timedelta

OID=re.compile(r"[0-9a-f]{32}")
class NativeRouteGate(Exception):pass
def need(x,c):
    if not x:raise NativeRouteGate(c)
def canon(d):return json.dumps(d,sort_keys=True,separators=(",",":")).encode()
class DirectoryFixture:
    def __init__(self,allowed_hosts,fixture_key):
        need(all(isinstance(h,str) and re.fullmatch(r"[a-z0-9.-]+\.invalid",h) for h in allowed_hosts),"fixture_host_allowlist")
        need(isinstance(fixture_key,bytes) and len(fixture_key)>=32,"fixture_key")
        self.hosts=set(allowed_hosts);self.key=fixture_key;self.routes={}
    def sign(self,proof):return hmac.new(self.key,canon(proof),hashlib.sha256).hexdigest()
    def register(self,proof,signature):
        need(set(proof)=={"tenant","installation","url","observed","checks"},"route_fields")
        need(type(signature) is str and hmac.compare_digest(self.sign(proof),signature),"route_signature")
        need(all(isinstance(proof[k],str) and OID.fullmatch(proof[k]) for k in ("tenant","installation")),"route_identity")
        u=urlsplit(proof["url"])
        need(u.scheme=="https" and u.hostname in self.hosts and u.path in ("/admin","/admin/") and u.port in (None,443)
             and not u.username and not u.password and not u.query and not u.fragment,"route_not_allowlisted")
        expected={"canonical_trusted_host","native_admin_available","private_gateway_mfa",
                  "origin_not_public_admin","admin_api_restricted","customer_protocols_unchanged","owner_authorized"}
        need(proof["checks"]=={k:True for k in expected},"route_proof_incomplete")
        at=datetime.fromisoformat(proof["observed"]);now=datetime.now(timezone.utc)
        need(at.tzinfo is not None and now-timedelta(hours=24)<=at<=now+timedelta(minutes=1),"route_proof_stale")
        key=(proof["tenant"],proof["installation"])
        self.routes[key]=proof
    def resolve(self,role,tenant,installation):
        need(role in ("master","operador"),"native_route_role")
        r=self.routes.get((tenant,installation));need(r is not None,"no_verified_native_route")
        at=datetime.fromisoformat(r["observed"])
        need(datetime.now(timezone.utc)-at<=timedelta(hours=24),"route_proof_stale")
        # Only direct URL. No creds, query, token, iframe, redirect proxy.
        return r["url"]
