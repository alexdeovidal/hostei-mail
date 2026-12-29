"""Exact hardened runtime alternate admin host characterization, synthetic.
No real DNS, provider, accounts, credentials, OAuth grants or public listeners.
"""
import json
import urllib.request
import urllib.error
import secrets
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"production"))
import native_schema2_fixture as f

CANON="mail.example.org"
ALT="admin.example.net"
def fetch(host,path):
    req=urllib.request.Request(f.ENV["STALWART_URL"]+path,headers={"Host":host})
    # Never follow redirects to public DNS; exact internal Docker bridge only.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*a,**kw):return None
    try:
        with urllib.request.build_opener(NoRedirect()).open(req,timeout=10) as r:return r.status,r.read(1000000)
    except urllib.error.HTTPError as e:return e.code,b""

def discovery(host):
    stat,body=fetch(host,"/.well-known/oauth-authorization-server")
    assert stat==200,"oauth_metadata_unavailable"
    d=json.loads(body)
    return {k:d[k] for k in ("issuer","authorization_endpoint","token_endpoint")}

def normal_boot(admin_user,admin_pw):
    f.run("docker","stop","--time","20","hostei-native-source")
    f.run("docker","rm","hostei-native-source")
    f.run(*(f.BASE+["--name","hostei-native-source","--network","hostei-native-source-net",
       "-v","hostei-native-source-data:/var/lib/stalwart","-v","hostei-native-source-config:/etc/stalwart",
       "-v",str(f.KEYS)+":/keys:ro","-v",str(f.BACKUP)+":/backup",f.IMAGE]))
    f.set_runtime("hostei-native-source","hostei-native-source-net")
    f.ENV["STALWART_USER"]=admin_user;f.ENV["STALWART_PASSWORD"]=admin_pw
    f.repeat_until(lambda:f.ready(admin_user,admin_pw),seconds=120)
    assert not f.ready("admin","bootstrap-secret"),"recovery_mode_must_be_disabled"

def main():
    f.assert_runner();f.ROOT.mkdir(mode=0o700);f.KEYS.mkdir();f.BACKUP.mkdir();f.boot_fresh()
    domains=[json.loads(line) for line in f.cli("query","Domain","--fields","id,name","--json",capture_output=True,text=True).stdout.splitlines() if line.strip()]
    target=[x["id"] for x in domains if x["name"]=="example.org"];assert len(target)==1
    pw=secrets.token_urlsafe(24)
    f.cli("create","Account/User","--field","name=private-admin-fixture","--field","domainId="+target[0],
          "--field",'roles={"@type":"Admin"}',"--field","credentials="+json.dumps({"0":{"@type":"Password","secret":pw}}),capture_output=True)
    normal_boot("private-admin-fixture@example.org",pw)
    baseline=discovery(CANON)
    assert baseline["issuer"]=="https://"+CANON and baseline["authorization_endpoint"].startswith("https://"+CANON+"/"),"canonical"
    assert discovery(ALT)==baseline,"alternate_metadata_changed_issuer"
    canonical=fetch(CANON,"/admin/oauth-client.json")[0]
    alternate=fetch(ALT,"/admin/oauth-client.json")[0]
    print("Native OAuth client-document HTTP statuses, normal mode",canonical,alternate,flush=True)
    assert canonical==200 and alternate==404,"trusted_host_boundary"
    # Official docs describe service-host trust (JMAP/CalDAV/CardDAV/WebDAV).
    # Characterize a non-JMAP alternate hostname in DISPOSABLE fixture only.
    # It changes advertised CalDAV endpoint, therefore is not proposed live.
    services={k:{"cleartext":False} for k in ("caldav","carddav","imap","jmap","managesieve","pop3","smtp","webdav")}
    services["caldav"]["hostname"]=ALT
    f.cli("update","SystemSettings","--field","services="+json.dumps(services,separators=(",",":")),capture_output=True)
    f.run("docker","restart","hostei-native-source")
    f.repeat_until(lambda:f.ready("private-admin-fixture@example.org",pw),seconds=120)
    assert discovery(CANON)==baseline and discovery(ALT)==baseline,"canonical_issuer_preservation"
    c=fetch(CANON,"/admin/oauth-client.json")[0];a=fetch(ALT,"/admin/oauth-client.json")[0]
    print("After synthetic alternate CalDAV service hostname, client-document statuses",c,a,flush=True)
    assert c==200 and a==200,"alternate_service_host_trust"
    # A new host can serve a client metadata document, but actual login still
    # uses canonical OAuth origin; no complete OAuth login proven here.
    print("NATIVE_ADMIN_HOST_BOUNDARY_PASS: normal runtime canonical trusted; alternate rejected until service hostname; canonical issuer unchanged; alternate service settings change client advertisement; no public gateway or OAuth login proved",flush=True)

if __name__=="__main__":main()
