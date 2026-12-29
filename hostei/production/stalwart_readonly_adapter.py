"""Stalwart Community read-only COUNT adapter: fixed operation and domain ID.
No generic JMAP proxy. No Get, mailbox access, impersonation or mutations.
Real deployment requires local network confinement, immutable verified binding
and exact permission tests in pinned engine. Synthetic runner transport below.
"""
import json
import re
import ssl
import urllib.error
import urllib.request
from urllib.parse import urlsplit

CORE="urn:ietf:params:jmap:core"
MGMT="urn:stalwart:jmap"
MAIL="urn:ietf:params:jmap:mail"
MAX_RESPONSE=128*1024
PERMISSIONS={"authenticate":True,"sysAccountQuery":True}
ID=re.compile(r"[A-Za-z0-9_-]{1,128}")
class AdapterGate(Exception):pass

def require(ok,reason):
    if not ok:raise AdapterGate(reason)
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None

def transport(endpoint,auth_header,fixture=False,fixture_host=None):
    """Return fixed HTTPS requester (HTTP only isolated CI private bridge).
    Caller supplies credential from local protected vault; no logs or redirects.
    The closure is private to collector process, never exposed to BFF/browser.
    """
    from ipaddress import ip_address,IPv4Network
    from os import environ
    u=urlsplit(endpoint)
    require(u.path in ("","/") and not u.query and not u.fragment and not u.username and not u.password,"endpoint")
    if fixture:
        require(environ.get("GITHUB_ACTIONS")=="true" and environ.get("RUNNER_ENVIRONMENT")=="github-hosted","fixture_only")
        require(u.scheme=="http" and u.hostname==fixture_host and u.port==8080
                and ip_address(u.hostname) in IPv4Network("172.16.0.0/12"),"private_fixture_endpoint")
    else:
        require(u.scheme=="https" and u.hostname and (u.port is None or u.port==443),"https_required")
    require(isinstance(auth_header,str) and auth_header.startswith(("Bearer ","Basic ")) and "\r" not in auth_header and "\n" not in auth_header,"authorization_format")
    url=endpoint.rstrip("/")+"/jmap/"
    opener=urllib.request.build_opener(NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    def request(method,args,using=(CORE,MGMT)):
        # This function is internal and cannot accept arbitrary methods from
        # any network request. Exposed production interface is count only.
        data=json.dumps({"using":list(using),"methodCalls":[[method,args,"count"]]},separators=(",",":")).encode()
        req=urllib.request.Request(url,data=data,method="POST",headers={"Authorization":auth_header,"Content-Type":"application/json"})
        try:
            with opener.open(req,timeout=10) as r:
                require(r.status==200,"jmap_http_status")
                raw=r.read(MAX_RESPONSE+1);require(len(raw)<=MAX_RESPONSE,"response_limit")
                doc=json.loads(raw)
        except urllib.error.HTTPError as error:
            if error.code in (401,403):raise AdapterGate('jmap_http_denied') from None
            raise AdapterGate('jmap_request_failed') from None
        except (urllib.error.URLError,ValueError,TimeoutError):
            raise AdapterGate("jmap_request_failed") from None
        require(isinstance(doc,dict) and isinstance(doc.get("methodResponses"),list) and len(doc["methodResponses"])==1,"jmap_response")
        response=doc["methodResponses"][0]
        require(isinstance(response,list) and len(response)==3 and response[2]=="count" and isinstance(response[1],dict),"jmap_response_shape")
        return response[0],response[1]
    return request

class CountAdapter:
    def __init__(self,request,installation,tenant,domain_id):
        require(all(isinstance(k,str) and ID.fullmatch(k) for k in (installation,tenant,domain_id)),"binding")
        self._request=request;self._scope=(installation,tenant);self._domain=domain_id
    def accounts(self,installation,tenant):
        require((installation,tenant)==self._scope,"tenant_scope")
        # Fetch at most one opaque ID in protocol response; discard it locally.
        # Never issue Account/get; total covers User, Group, Resource objects.
        method,payload=self._request("x:Account/query",{"filter":{"domainId":self._domain},"limit":1,"calculateTotal":True})
        require(method=="x:Account/query","read_permission_not_proved")
        require(set(payload).issubset({"accountId","queryState","canCalculateChanges","position","ids","total","limit"})
                and type(payload.get("total")) is int and 0<=payload["total"]<=10**6
                and isinstance(payload.get("ids"),list) and len(payload["ids"])<=1,"account_query_shape")
        require(payload.get("position",0)==0,"query_position")
        return {"account_objects":payload["total"],"domain_count":1,
                "account_usage_bytes":None,"quota_bytes":None,"queue_depth":None,
                "abuse_counters":None,"source":"STALWART_QUERY_ONLY"}


class StalwartCountProvider:
    """Bridge provider adapter; no generic endpoint. Binding vps checked too."""
    def __init__(self,adapter,vps):
        require(isinstance(vps,str) and ID.fullmatch(vps),"vps_binding")
        self._adapter=adapter;self._vps=vps
    def mail_counters(self,installation,tenant,vps):
        require(vps==self._vps,"vps_scope")
        return self._adapter.accounts(installation,tenant)
