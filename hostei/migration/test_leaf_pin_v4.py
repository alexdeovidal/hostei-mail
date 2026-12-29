"""Disposable loopback TLS proof of exact v4 source client, no real host/data."""
import hashlib,http.server,json,pathlib,ssl,subprocess,tempfile,threading,time,unittest
from automated_window import LeafPinnedV2
from window_health import REQUIRED,verify_health,MIB
CAP=["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"]
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_GET(self):
        self.server.hits+=1
        if self.headers.get("Authorization")!="Bearer API_fixture_loopback":
            self.send_error(403);return
        base="https://localhost:"+str(self.server.server_port)
        if self.path=="/jmap/session":
            result={"primaryAccounts":{CAP[1]:"fixture"},"accounts":{"fixture":{}},"apiUrl":base+"/jmap/","uploadUrl":base+"/jmap/upload/{accountId}","capabilities":{CAP[0]:{"maxSizeUpload":10000}}}
        elif self.path=="/migration/status":
            result={"version":1,"workUntil":self.server.work,"expires":self.server.expiry,"sampledAt":time.time(),"samples":2,"current":40*MIB,"peak":41*MIB,"limit":256*MIB,"events":{k:0 for k in REQUIRED},"highStreak":0,"stop":False}
        else:self.send_error(403);return
        body=json.dumps(result).encode();self.send_response(200);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
class Pin(unittest.TestCase):
    def test_leaf_peer_ca_and_health_bound(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)
            for name in ("one","two"):
                subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost","-keyout",str(p/(name+".key")),"-out",str(p/(name+".crt"))],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            srv=http.server.ThreadingHTTPServer(("127.0.0.1",0),Handler);srv.hits=0;srv.work=time.time()+90;srv.expiry=srv.work+30
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.load_cert_chain(p/"one.crt",p/"one.key");srv.socket=ctx.wrap_socket(srv.socket,server_side=True)
            t=threading.Thread(target=srv.serve_forever,daemon=True);t.start()
            try:
                sha=hashlib.sha256(ssl.PEM_cert_to_DER_cert((p/"one.crt").read_text())).hexdigest()
                def client(peer="127.0.0.1",leaf=sha,ca="one"):
                    return LeafPinnedV2("localhost",srv.server_port,peer,str(p/(ca+".crt")),"fixture","API_fixture_loopback",leaf_sha=leaf)
                ok=client();self.assertEqual(ok.aid,"fixture")
                self.assertEqual(verify_health(ok.health(),srv.work,srv.expiry,time.time()),2)
                self.assertEqual(srv.hits,2)
                for args in ({"leaf":"0"*64},{"peer":"192.0.2.1"},{"ca":"two"}):
                    with self.assertRaises(Exception):client(**args)
                    self.assertEqual(srv.hits,2,"invalid transport sent HTTP authentication")
                print("PASS actual TLS correct pin; wrong leaf, peer, and CA rejected BEFORE HTTP")
            finally:srv.shutdown();srv.server_close();t.join()
if __name__=="__main__":unittest.main()
