"""CI-only synthetic shared JMAP + two isolated webmail origins via Traefik."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from render_edge import APEX, LEGACY, JMAP, ADMIN, CORS, ORIGINS, build_edge, merge_cors

class PolicyTests(unittest.TestCase):
    def test_production_shape(self):
        # Public example only; actual Cloudflare list is fetched and verified at deployment.
        e=build_edge(entrypoint="websecure",resolver="letsencrypt",
          cidrs=["173.245.48.0/20","2400:cb00::/32"],www=True)
        h=e["http"]; self.assertEqual(set(h["routers"]),{"hboxai-webmail","hboxai-www"})
        self.assertEqual(h["services"]["hboxai-webmail"]["loadBalancer"]["servers"],
                         [{"url":"http://hboxai-webmail:3000"}])
        self.assertNotIn("cors",json.dumps(e).lower())
        self.assertNotIn(ADMIN,json.dumps(e))
        self.assertNotIn(LEGACY,json.dumps(e))
        self.assertIn("no-store",json.dumps(e))
        self.assertNotIn("Content-Security-Policy",json.dumps(e))
    def test_cors_merge_is_exact_and_preserves_other_fields(self):
        old={**CORS,"accessControlAllowOriginList":[ORIGINS[0]],"customResponseHeaders":{"X-Example":"keep"}}
        result=merge_cors(old)
        self.assertEqual(result["accessControlAllowOriginList"],ORIGINS)
        self.assertEqual(result["customResponseHeaders"],old["customResponseHeaders"])
        self.assertEqual(old["accessControlAllowOriginList"],[ORIGINS[0]])
        for bad in ["*",["*"],["https://evil.invalid"],ORIGINS]:
            with self.assertRaises(ValueError):merge_cors({**old,"accessControlAllowOriginList":bad})
        with self.assertRaises(ValueError):merge_cors({**old,"accessControlAllowCredentials":False})
    def test_reject_invalid_inputs(self):
        for ranges in [["0.0.0.0/0","::/0"],["127.0.0.1/32","::1/128"],["173.245.48.0/20"]]:
            with self.assertRaises(ValueError):
                build_edge(entrypoint="websecure",resolver="letsencrypt",cidrs=ranges)
        with self.assertRaises(ValueError):
            build_edge(entrypoint="websecure",resolver="wrong",cidrs=["173.245.48.0/20","2400:cb00::/32"])

def render_fixture(output,cert,key):
    e=build_edge(entrypoint="websecure",resolver=None,cidrs=["127.0.0.1/32"],www=True,fixture=True)
    h=e["http"]; h["middlewares"]["hostei-webmail-cors"]={"headers":CORS}
    # The fixture deliberately uses a nonstandard TLS port only; production stays 443.
    h["middlewares"]["hboxai-www-redirect"]["redirectRegex"]["regex"]=r"^https://www\.hboxai\.com(:14443)?/.*$"
    f={"headers":{"customRequestHeaders":{"X-Forwarded-Host":LEGACY,"X-Forwarded-Proto":"https"}}}
    h["middlewares"]["fixture-legacy-forwarded"]=f
    h["routers"]["fixture-legacy"]={"entryPoints":["websecure"],"rule":f"Host(`{LEGACY}`)",
        "service":"fixture-legacy","middlewares":["fixture-legacy-forwarded"],"tls":{}}
    h["routers"]["fixture-jmap"]={"entryPoints":["websecure"],
       "rule":f"Host(`{JMAP}`) && (PathPrefix(`/jmap`) || Path(`/.well-known/jmap`))",
       "service":"fixture-jmap","middlewares":["hostei-webmail-cors"],"tls":{}}
    h["services"].update({"fixture-legacy":{"loadBalancer":{"servers":[{"url":"http://127.0.0.1:13000"}]}},
       "fixture-jmap":{"loadBalancer":{"servers":[{"url":"http://127.0.0.1:18080"}]}}})
    e["tls"]={"certificates":[{"certFile":cert,"keyFile":key}]}
    Path(output).write_text(json.dumps(e,indent=2))

def request(host,path,*,method="GET",extra=(),payload=None):
    # These four public-looking hostnames are forcibly resolved to loopback,
    # test SSL cert only; curl cannot follow redirect/remote host.
    assert os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("RUNNER_ENVIRONMENT")=="github-hosted"
    assert host in {APEX,LEGACY,JMAP,ADMIN,"www."+APEX}
    assert path.startswith("/") and not path.startswith("//")
    with tempfile.TemporaryDirectory() as d:
        hdr=Path(d)/"headers"; body=Path(d)/"body"
        cmd=["curl","--silent","--show-error","--noproxy","*","--connect-timeout","5","--max-time","20",
             "--resolve",f"{host}:14443:127.0.0.1","--cacert",os.environ["FIXTURE_CERT"],
             *(["--head"] if method=="HEAD" else ["-X",method]),"-D",str(hdr),"-o",str(body),"-w","%{http_code}",
             "https://"+host+":14443"+path]
        for h in extra:cmd += ["-H",h]
        if payload is not None:cmd+=["--data-binary",json.dumps(payload)]
        code=subprocess.check_output(cmd,text=True)
        parsed={}
        for line in hdr.read_text().splitlines():
            if ":" in line:
                k,v=line.split(":",1);parsed.setdefault(k.lower(),[]).append(v.strip())
        return int(code),parsed,body.read_text(errors="replace")

def check_cors():
    # Origin allowlist deliberately excludes unregistered www and admin,
    # sibling, port, null, suffix spoofing and HTTP.
    for origin in ORIGINS+["https://www.hboxai.com","https://admin.hboxai.com",
      "https://hboxai.com.evil.invalid","http://hboxai.com","https://hboxai.com:444","null"]:
        code,h,_=request(JMAP,"/jmap/",method="OPTIONS",extra=["Origin: "+origin,
           "Access-Control-Request-Method: POST","Access-Control-Request-Headers: Authorization, Content-Type"])
        if origin in ORIGINS:
            assert code==200 and h.get("access-control-allow-origin")==[origin],(code,origin)
            assert h.get("access-control-allow-credentials")==["true"]
            # Traefik synthesizes preflight itself. Verify Vary on the actual
            # upstream response (addVaryHeader applies on forwarded responses).
            actual,h2,_=request(JMAP,"/jmap/session",extra=["Origin: "+origin])
            assert actual in (200,401,403,404),(actual,origin)
            assert h2.get("access-control-allow-origin")==[origin],(actual,origin)
            assert "origin" in ",".join(h2.get("vary",[])).lower(),(actual,origin)
        else:assert not h.get("access-control-allow-origin"),origin
def check_routes():
    for host,route in [(APEX,"/admin"),(APEX,"/pt/admin"),(APEX,"/api/admin/settings"),
                       (APEX,"/setup"),(APEX,"/api/health/live"),(JMAP,"/admin"),
                       (JMAP,"/api"),(ADMIN,"/"),("www."+APEX,"/api/auth/session")]:
        assert request(host,route)[0]==404,(host,route)
    for host in (APEX,LEGACY):
        c,h,_=request(host,"/pt/login");assert c==200,(host,c)
        csp=" ".join(h.get("content-security-policy",[]))
        directives={x.strip().split(" ",1)[0]:x.strip().split(" ",1)[1] for x in csp.split(";") if " " in x.strip()}
        # Upstream allows self-framing (not third-party) for Safari PDF preview.
        assert directives.get("frame-ancestors")=="'self'",(host,directives.get("frame-ancestors"))
        assert "'nonce-" in directives.get("script-src","") and "'unsafe-eval'" not in directives.get("script-src",""),host
        assert h.get("x-frame-options")==["SAMEORIGIN"],host
        if host==APEX:assert h["cache-control"]==["private, no-store"]
def check_www():
    for method in ("GET","HEAD"):
        code,h,_=request("www."+APEX,"/?token=synthetic-not-forwarded",method=method)
        assert code in (301,302,307,308) and h["location"]==["https://hboxai.com/"],(code,h.get("location"))
    assert request("www."+APEX,"/",method="POST")[0]==404
def check_sessions():
    payload={"serverUrl":"http://127.0.0.1:18080","username":"migrate@example.org",
             "password":"synthetic-Migration-Auth-2026!","remember":False}
    def login(host):
        # Traefik is intentionally on fixture port 14443. Send Origin with same
        # public hostname + browser Sec-Fetch-Site exact, production uses 443.
        c,h,_=request(host,"/api/auth/session",method="POST",extra=["Content-Type: application/json",
            "Origin: https://"+host+":14443","Sec-Fetch-Site: same-origin"],payload=payload)
        assert c==200,(host,c)
        token=next(x for x in h.get("set-cookie",[]) if x.startswith("jmap_session="))
        low=token.lower()
        assert "; secure" in low and "; httponly" in low and "samesite=lax" in low
        assert "domain=" not in low and "path=/" in low
        return token.split(";",1)[0]
    old=login(LEGACY)
    assert request(LEGACY,"/api/auth/session",extra=["Cookie: "+old])[0]==200
    assert request(APEX,"/api/auth/session")[0]==401
    assert request(APEX,"/api/auth/session",extra=["Cookie: "+old])[0]==401
    new=login(APEX);assert old!=new
    assert request(APEX,"/api/auth/session",extra=["Cookie: "+new])[0]==200
    assert request(LEGACY,"/api/auth/session",extra=["Cookie: "+new])[0]==401
    assert request(LEGACY,"/api/auth/session",extra=["Cookie: "+old])[0]==200
    for origin,site in [("https://hboxai.com.evil.invalid","cross-site"),("https://admin.hboxai.com","same-site"),("https://"+LEGACY,"cross-site")]:
        c,_,_=request(APEX,"/api/auth/session",method="POST",extra=["Content-Type: application/json",
          "Origin: "+origin,"Sec-Fetch-Site: "+site,"Cookie: "+new],payload=payload)
        assert c==403,(origin,c)
    assert request(APEX,"/api/auth/session",extra=["Cookie: "+new])[0]==200
def run_http():
    # Run independent groups even if one fails; report only status, never cookies.
    failures=[]
    for check in (check_cors,check_routes,check_www,check_sessions):
        try:
            check();print("PASS:",check.__name__)
        except Exception as exc:
            import traceback
            traceback.print_exc();failures.append(check.__name__)
    assert not failures,"fixture groups failed: "+",".join(failures)
    print("PASS: pinned dual-origin service, exact CORS, deny routes, safe www redirect, CSP, secure host-only cookies, replay rejection, CSRF and retained legacy session")

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--render",nargs=3,metavar=("OUTPUT","CERT","KEY"))
    p.add_argument("--http",action="store_true")
    a=p.parse_args()
    if a.render: render_fixture(*a.render)
    elif a.http:run_http()
    else:unittest.main(argv=[__file__])
