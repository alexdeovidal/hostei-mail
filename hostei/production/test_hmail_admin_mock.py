"""Test real HTTP entrypoint on loopback with fixture-only OIDC claim."""
import http.client
import json
import tempfile
import threading
import unittest
import uuid
from pathlib import Path
from urllib.parse import urlencode
from wsgiref.simple_server import make_server, WSGIRequestHandler
from hmail_admin_mock import AdminFixture,ORIGIN
from provisioning_pool_mock import Pool,MockCustodian
from test_provisioning_pool_mock import fixture_slot
from test_hmail_telemetry_mock import fixture_bindings,fixture_sample
from hmail_telemetry_mock import TelemetryStore

class Quiet(WSGIRequestHandler):
    def log_message(self,*args):pass

def uid():return uuid.uuid4().hex

class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.custody=MockCustodian(b"t"*32)
        self.pool=Pool(Path(self.tmp.name)/"pool.db",self.custody,fixture_sequential_http=True)
        slot=fixture_slot(10**10);self.pool.add_attested_slot(slot,self.custody.sign(slot))
        a=fixture_bindings(tenant='1'*32);b=fixture_bindings(tenant='2'*32,vps=a[0].vps)
        self.telemetry=TelemetryStore(Path(self.tmp.name)/'telemetry.db',a+b,fixture_sequential_http=True)
        for role in a:self.telemetry.ingest(*fixture_sample(role))
        self.app=AdminFixture(self.pool,self.telemetry)
        self.ep=make_server("127.0.0.1",0,self.app,handler_class=Quiet)
        self.thread=threading.Thread(target=self.ep.serve_forever,daemon=True);self.thread.start()
    def tearDown(self):
        self.ep.shutdown();self.thread.join();self.ep.server_close();self.telemetry.close();self.pool.close();self.tmp.cleanup()
    def http(self,method,path="/",token=None,params=None,origin=ORIGIN):
        h={}
        if token:h["Cookie"]="__Host-hmail-fixture="+token
        data=None
        if params is not None:
            data=urlencode(params);h["Content-Type"]="application/x-www-form-urlencoded";h["Origin"]=origin
        c=http.client.HTTPConnection("127.0.0.1",self.ep.server_port,timeout=3)
        try:
            c.request(method,path,data,headers=h);r=c.getresponse();return r.status,dict(r.getheaders()),r.read().decode()
        finally:c.close()
    def session(self,role,**kwargs):
        token,cookie=self.app.issue_test_session(uid(),role,**kwargs)
        return token,cookie,self.app.sessions[token].csrf
    def test_master_dashboard_through_http_and_security_headers(self):
        st,t,b=self.http("GET");self.assertEqual(st,401)
        tok,cookie,csrf=self.session("master")
        for flag in ("__Host-hmail-fixture","Secure","HttpOnly","SameSite=Strict","Path=/"):
            self.assertIn(flag,cookie)
        st,h,b=self.http("GET",token=tok);self.assertEqual(st,200)
        for text in ("HBox AI Admin","Empresas e domínios","Segurança, abuso e reputação","Armazenamento e recuperação",
                    "Solicitações auditadas","DEMONSTRAÇÃO ISOLADA","Cadastrar empresa","Slots livres","Quota"):
            self.assertIn(text.lower(),b.lower())
        self.assertIn("frame-ancestors 'none'",h["Content-Security-Policy"]);self.assertEqual(h["Cache-Control"],"no-store")
        self.assertNotIn("vault://",b);self.assertNotIn("access_key",b)
        no_mfa,_,_=self.session("master",mfa=False);self.assertEqual(self.http("GET",token=no_mfa)[0],401)
        expired,_,_=self.session("master",ttl=-1);self.assertEqual(self.http("GET",token=expired)[0],401)
    def test_telemetry_read_only_api_and_no_private_fields(self):
        self.assertEqual(self.http("GET","/telemetry")[0],401)
        aud,_,_=self.session("auditor")
        st,h,body=self.http("GET","/telemetry",aud);self.assertEqual(st,200)
        self.assertIn("application/json",h["Content-Type"]);d=json.loads(body)
        self.assertTrue(d["fixture"]);self.assertEqual(len(d["companies"]),2)
        self.assertEqual(d["companies"]["1"*32]["storage"]["data"]["current_objects"],35)
        self.assertEqual(d["companies"]["2"*32]["stalwart"]["state"],"SEM_DADOS")
        self.assertNotIn("receipt_sha256",body);self.assertNotIn("fixture_key",body);self.assertNotIn('"identity":',body)
        self.assertEqual(self.http("POST","/telemetry",aud,{"ignored":"x"})[0],405)
        self.assertEqual(len(self.app.requests),0)
    def test_role_and_csrf_and_no_get_mutation(self):
        auditor,_,c=self.session("auditor")
        st,h,b=self.http("GET",token=auditor);self.assertNotIn("Cadastrar empresa",b)
        x={"csrf":c,"request":uid(),"action":"quota","company":"1"*32,"note":"fixture"}
        self.assertEqual(self.http("POST","/workflow",auditor,x)[0],403)
        oper,_,c=self.session("operador");x["csrf"]=c
        self.assertEqual(self.http("GET","/workflow",oper)[0],405)
        self.assertEqual(self.http("POST","/workflow",oper,x,origin="https://untrusted.invalid")[0],403)
        x["csrf"]="wrong";self.assertEqual(self.http("POST","/workflow",oper,x)[0],403)
        x["csrf"]=c;x["action"]="limitar_envio";self.assertEqual(self.http("POST","/workflow",oper,x)[0],403)
        self.assertEqual(len(self.app.requests),0)
    def test_pool_reservation_idempotence_and_escaped_fixture_company(self):
        op,_,c=self.session("operador")
        rid=uid();x={"csrf":c,"request":rid,"action":"nova_empresa","domain":"terceira.invalid",
                     "name":"<script>alert(1)</script>","estimated_gb":"2"}
        self.assertEqual(self.http("POST","/workflow",op,x)[0],303)
        self.assertEqual(self.pool.report()["eligible_free"],0)
        self.assertEqual(self.http("POST","/workflow",op,x)[0],303)
        st,h,b=self.http("GET",token=op);self.assertIn("terceira.invalid",b)
        self.assertIn("&lt;script&gt;",b);self.assertNotIn("<script>alert(1)</script>",b)
        self.assertEqual(len(self.app.requests),1)
        x["domain"]="quarto.invalid";self.assertEqual(self.http("POST","/workflow",op,x)[0],403)
        x["request"]=uid();self.assertEqual(self.http("POST","/workflow",op,x)[0],403)
        x["domain"]="actual.example.com";self.assertEqual(self.http("POST","/workflow",op,x)[0],403)
        self.assertEqual(len(self.app.companies),3)
    def test_separate_approval_only_records_request_no_provider_call(self):
        m,_,c=self.session("master")
        q=dict(csrf=c,request=uid(),action="limitar_envio",company="2"*32,note="fixture")
        self.assertEqual(self.http("POST","/workflow",m,q)[0],303)
        same=dict(csrf=c,request=uid(),action="aprovar",target=q["request"])
        self.assertEqual(self.http("POST","/workflow",m,same)[0],403)
        second,_,c2=self.session("master");same["csrf"]=c2
        self.assertEqual(self.http("POST","/workflow",second,same)[0],303)
        self.assertEqual(self.app.requests[q["request"]]["stage"],"REVISADO · não executado")
        self.assertEqual(self.app.companies["2"*32]["rate"],91)
        self.assertEqual(len(self.app.audit),2)

if __name__=="__main__":unittest.main(verbosity=2)
