"""Disposable Moto S3 latency proxy. Fixed fixture destination, no user data.
100 ms/request delay, bounded streaming, no arbitrary upstream or credentials.
"""
import http.server,http.client,os,time
BLOCK=1024*1024
MAX=128*BLOCK
class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version="HTTP/1.0"
    def log_message(self,*a):pass
    def do_GET(self):self.forward()
    def do_HEAD(self):self.forward()
    def do_PUT(self):self.forward()
    def do_POST(self):self.forward()
    def do_DELETE(self):self.forward()
    def forward(self):
        assert os.getenv("HOSTEI_SYNTHETIC_STRESS")=="true"
        if not self.path.startswith("/") or self.path.startswith("//") or self.headers.get("Transfer-Encoding"):
            self.send_error(400);return
        try:length=int(self.headers.get("Content-Length","0"))
        except ValueError:self.send_error(400);return
        if not 0<=length<=MAX:self.send_error(413);return
        time.sleep(.1)
        upstream=http.client.HTTPConnection("hostei-stress-moto",5000,timeout=120)
        try:
            upstream.putrequest(self.command,self.path,skip_host=True,skip_accept_encoding=True)
            for k,v in self.headers.items():
                if k.lower() not in ("connection","transfer-encoding","expect","proxy-connection"):
                    upstream.putheader(k,v)
            upstream.putheader("Connection","close");upstream.endheaders()
            remaining=length
            while remaining:
                b=self.rfile.read(min(BLOCK,remaining))
                if not b:raise OSError("short synthetic request")
                upstream.send(b);remaining-=len(b)
            response=upstream.getresponse();self.send_response(response.status)
            for k,v in response.getheaders():
                if k.lower() not in ("connection","transfer-encoding","server","date"):
                    self.send_header(k,v)
            self.send_header("Connection","close");self.end_headers()
            if self.command!="HEAD":
                while True:
                    b=response.read(BLOCK)
                    if not b:break
                    self.wfile.write(b)
        except (OSError,http.client.HTTPException):
            self.close_connection=True
        finally:upstream.close()
if __name__=="__main__":
    assert os.getenv("HOSTEI_SYNTHETIC_STRESS")=="true"
    http.server.ThreadingHTTPServer(("0.0.0.0",5001),Handler).serve_forever()
