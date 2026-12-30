"""Temporary, tightly scoped HTTPS migration gateway. Standard library only.
CI synthetic fixture; deployment requires independent firewall + timer, isolated
backend peer, explicitly pinned TLS cert and operator-reviewed root config.
Never logs headers, tokens, paths, messages, account identifiers or response bodies.
"""
import http.server,http.client,ipaddress,json,os,re,socketserver,ssl,threading,time,urllib.parse
from envelope_receiver import LocalJmap,receive,MAX_TOTAL,MAX_MANIFEST
import sqlite3,imaplib,stat
import local_imap_append as imap
from gateway_memory import admit_envelope,release_allocator
from window_health import WindowHealth
BLOCK=1024*1024
CAPS={"urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"}
READ={"Email/query","Mailbox/get"}
MAX_JSON=256*1024
MAX_BLOB=128*1024*1024
def check(x):
    if not x:raise ValueError("request denied")
def json_unique(pairs):
    result={}
    for k,v in pairs:
        check(k not in result);result[k]=v
    return result
def validate_jmap(data,accounts):
    req=json.loads(data,object_pairs_hook=json_unique)
    check(set(req)=={"using","methodCalls"} and set(req["using"])<=CAPS)
    check(1<=len(req["methodCalls"])<=16)
    for method,args,callid in req["methodCalls"]:
        check(isinstance(args,dict) and args.get("accountId") in accounts)
        check(all(not k.startswith("#") for k in args))
        check(method in READ)
    return req

class Gateway(socketserver.ThreadingMixIn,http.server.HTTPServer):
    daemon_threads=True
    # Source worker cap is four. Reject excess connections without queue growth.
    request_queue_size=8
    allow_reuse_address=True
    def __init__(self,addr,config):
        self.cfg=config
        self.slots=threading.BoundedSemaphore(4)
        self.envelope_mutex=threading.Lock()
        self.envelopes={}
        self.uid_proof_busy=set();self.uid_proof=None
        self.envelope_budget=4+MAX_MANIFEST+MAX_TOTAL
        self.health=None
        self.storage=None
        # Explicit activation only. Validate immutable root-owned RO policy
        # and live aggregate before binding the listener. Default V4 unchanged.
        if "HOSTEI_STORAGE_GUARD" in os.environ or "HOSTEI_STORAGE_GUARD_LAB" in os.environ:
            from storage_policy import activation_requested,activate
            if activation_requested(os.environ):self.storage=activate(config)
        super().__init__(addr,Handler)
        self.timeout=1
        if os.getenv('HOSTEI_WINDOW_HEALTH')=='true':
            check(os.getenv('HOSTEI_MEMORY_GUARD')=='true')
            self.health=WindowHealth(config['work_until'],config['expires']);self.health.start()
        if 'HOSTEI_NATIVE_UID_PROOF' in os.environ:
            check(os.environ['HOSTEI_NATIVE_UID_PROOF']=='true' and self.health is not None)
            from uid_proof_gateway_lab import production_service
            self.uid_proof=production_service(config,lambda:time.time()<config['drain_until'] and not self.health.status()['stop'])
    def storage_reserve(self,count):
        if self.storage is None:return None
        from autonomous_storage_guard import ScanRequired,WindowStopped
        deadline=time.monotonic()+45
        waited=False
        while True:
            try:
                self.health.admit()
                result=self.storage.reserve(count)
                if waited and os.getenv("HOSTEI_SYNTHETIC_FIXTURE")=="true":print("SYNTHETIC_STORAGE_WAIT_RESUMED",self.storage.synthetic_snapshot(),flush=True)
                return result
            except ScanRequired:
                # Bounded prior to payload/APPEND; do not send another request
                # or retry APPEND. Wait for a post-drain complete scan.
                if not waited:
                    if os.getenv("HOSTEI_SYNTHETIC_FIXTURE")=="true":print("SYNTHETIC_STORAGE_WAIT",self.storage.synthetic_snapshot(),flush=True)
                    waited=True
                if time.monotonic()>=deadline or time.time()+180>=self.cfg["work_until"]:
                    if os.getenv("HOSTEI_SYNTHETIC_FIXTURE")=="true":print("SYNTHETIC_STORAGE_WAIT_EXPIRED",self.storage.synthetic_snapshot(),flush=True)
                    try:self.storage.abort()
                    except WindowStopped:raise ValueError("storage wait rejected")
                time.sleep(.1)
            except WindowStopped:raise ValueError("storage stopped")
    def storage_preappend(self):
        if self.storage is None:return
        from autonomous_storage_guard import WindowStopped
        try:self.storage.check();self.health.admit()
        except WindowStopped:raise ValueError("storage stopped")
    def storage_release(self,ticket,success):
        if ticket is None:return
        from autonomous_storage_guard import WindowStopped
        try:self.storage.release(ticket,success=success)
        except WindowStopped:pass # existing failure still propagates; sticky stop
        finally:
            if os.getenv("HOSTEI_SYNTHETIC_FIXTURE")=="true":print("SYNTHETIC_STORAGE_RELEASE",self.storage.synthetic_snapshot(),flush=True)
    def server_close(self):
        if self.health is not None:self.health.close()
        super().server_close()
    def reserve_envelope(self,aid,length):
        with self.envelope_mutex:
            check(aid not in self.envelopes and aid not in self.uid_proof_busy and len(self.envelopes)<2)
            check(sum(self.envelopes.values())+length<=self.envelope_budget)
            if self.health is not None:self.health.admit()
            admit_envelope(length)
            self.envelopes[aid]=length
    def release_envelope(self,aid):
        # receive() has exited, including sessions and payload buffers. Trim
        # before admitting the next envelope for this account.
        try:release_allocator()
        finally:
            with self.envelope_mutex: del self.envelopes[aid]
    def process_request(self,request,addr):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request);return
        try:super().process_request(request,addr)
        except BaseException:
            self.slots.release();raise
    def process_request_thread(self,request,addr):
        try:super().process_request_thread(request,addr)
        finally:self.slots.release()
    def verify_request(self,sock,addr):
        return time.time()<self.cfg["expires"] and addr[0]==self.cfg["source_ip"]

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version="HTTP/1.0"
    def log_message(self,*args):pass
    def setup(self):
        self.request.settimeout(90)
        super().setup()
    def do_GET(self):self.handle_proxy()
    def do_POST(self):self.handle_proxy()
    def denied(self,code=403):
        self.send_response(code);self.send_header("Content-Length","0");self.end_headers()
    def handle_proxy(self):
        cfg=self.server.cfg; backend=None
        try:
            check(self.client_address[0]==cfg["source_ip"] and time.time()<cfg["expires"])
            check(len(self.headers.get_all("Host",[]))==1 and self.headers["Host"]==cfg["host_header"])
            auths=self.headers.get_all("Authorization",[])
            check(len(auths)==1 and re.fullmatch(r"Bearer API_[A-Za-z0-9_-]+",auths[0]))
            check(not self.headers.get_all("Transfer-Encoding",[]) and not self.headers.get_all("Expect",[]))
            check(len(self.path)<=2048 and not any(c in self.path for c in ("\\","\r","\n")))
            url=urllib.parse.urlsplit(self.path)
            check(not url.scheme and not url.netloc and not url.fragment)
            path=url.path;check(".." not in path and "%" not in path);typ=None;body=None;length=0
            if self.command=="GET":
                check(not self.headers.get_all("Content-Length",[]) or self.headers["Content-Length"]=="0")
                if path=="/migration/status":
                    check(not url.query and self.server.health is not None)
                    LocalJmap(cfg,auths[0]) # same exact account authentication, never proxy arbitrary request
                    state=self.server.health.status()
                    if self.server.storage is not None:
                        from autonomous_storage_guard import WindowStopped
                        try:self.server.storage.check()
                        except WindowStopped:state["stop"]=True
                    response=json.dumps(state,separators=(",",":")).encode()
                    self.send_response(200);self.send_header("Content-Type","application/json");self.send_header("Cache-Control","no-store");self.send_header("Content-Length",str(len(response)));self.end_headers();self.wfile.write(response);return
                if path in ("/jmap/session","/.well-known/jmap"):check(not url.query)
                else:raise ValueError("raw downloads prohibited in v2 gateway")
            elif self.command=="POST":
                check(not url.query and len(self.headers.get_all("Content-Length",[]))==1 and self.headers["Content-Length"].isdigit())
                length=int(self.headers["Content-Length"]);typ=self.headers.get("Content-Type")
                if path=="/uid-proof":
                    from uid_proof_gateway_lab import MAX_REQUEST
                    check(self.server.uid_proof is not None and typ=="application/json" and 0<length<=MAX_REQUEST and time.time()<cfg["drain_until"])
                    client=LocalJmap(cfg,auths[0])
                    with self.server.envelope_mutex:
                        check(client.aid not in self.server.envelopes and client.aid not in self.server.uid_proof_busy)
                        self.server.uid_proof_busy.add(client.aid)
                    try:
                        body=self.rfile.read(length);check(len(body)==length)
                        try:proof=self.server.uid_proof.handle(client,body)
                        except Exception:raise ValueError("uid proof rejected")
                        response=json.dumps(proof,separators=(",",":")).encode();check(len(response)<=MAX_REQUEST)
                        self.send_response(200);self.send_header("Content-Type","application/json");self.send_header("Cache-Control","no-store");self.send_header("Content-Length",str(len(response)));self.end_headers();self.wfile.write(response);return
                    finally:
                        with self.server.envelope_mutex:self.server.uid_proof_busy.remove(client.aid)
                if path=="/migration/envelope":
                    check(time.time()<cfg["work_until"] and typ=="application/vnd.hostei.mail-envelope" and 4<length<=4+MAX_MANIFEST+MAX_TOTAL)
                    client=LocalJmap(cfg,auths[0])
                    self.server.reserve_envelope(client.aid,length)
                    ticket=None;successful=False
                    def reserve_manifest(count):
                        nonlocal ticket
                        ticket=self.server.storage_reserve(count)
                    try:
                        db=sqlite3.connect("/run/migration-ledger/receipts.sqlite",timeout=15)
                        try: results=receive(self.rfile,length,client,db,
                                             before_payload=reserve_manifest,
                                             before_append=self.server.storage_preappend)
                        finally:db.close()
                        response=json.dumps({"verified":results},separators=(",",":")).encode()
                        self.send_response(200);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(response)));self.end_headers();self.wfile.write(response);successful=True;return
                    finally:
                        try:self.server.release_envelope(client.aid)
                        except BaseException:
                            successful=False
                            raise
                        finally:self.server.storage_release(ticket,successful)
                if path=="/jmap/":
                    check(0<length<=MAX_JSON and typ=="application/json")
                    body=self.rfile.read(length);check(len(body)==length);validate_jmap(body,{LocalJmap(cfg,auths[0]).aid})
                else:
                    raise ValueError("upload prohibited; only validated envelope")
            else:raise ValueError("method denied")
            backend=http.client.HTTPConnection(cfg["backend_ip"],cfg["backend_port"],timeout=90)
            backend.connect()
            backend.putrequest(self.command,self.path,skip_host=True,skip_accept_encoding=True)
            backend.putheader("Host",cfg["backend_host"]);backend.putheader("Authorization",auths[0])
            backend.putheader("Connection","close")
            if self.command=="POST":
                backend.putheader("Content-Type",typ);backend.putheader("Content-Length",str(length))
            backend.endheaders()
            if body is not None:backend.send(body)
            elif self.command=="POST":
                remain=length
                while remain:
                    check(time.time()<cfg["expires"])
                    b=self.rfile.read(min(remain,BLOCK));check(b);backend.send(b);remain-=len(b)
            r=backend.getresponse();check(200<=r.status<=599 and not (300<=r.status<400))
            self.send_response(r.status)
            for field in ("Content-Type","Content-Length"):
                if r.getheader(field):self.send_header(field,r.getheader(field))
            self.end_headers()
            while True:
                b=r.read(BLOCK)
                if not b:break
                self.wfile.write(b)
        except (ValueError,TypeError,KeyError,AttributeError,UnicodeError,json.JSONDecodeError):
            if os.getenv("HOSTEI_SYNTHETIC_FIXTURE")=="true":
                import traceback;traceback.print_exc()
            self.denied()
        except (OSError,http.client.HTTPException,sqlite3.Error,imaplib.IMAP4.error):
            if os.getenv("HOSTEI_SYNTHETIC_FIXTURE")=="true":
                import traceback;traceback.print_exc()
            self.close_connection=True
        finally:
            if backend:backend.close()

def main():
    fd=os.open("/run/migration/config.json",os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd) as f:
        st=os.fstat(f.fileno());check(stat.S_ISREG(st.st_mode) and st.st_size<=65536)
        if os.getenv("HOSTEI_SYNTHETIC_FIXTURE")!="true":check(st.st_uid==os.geteuid() and st.st_mode&0o077==0)
        cfg=json.load(f)
    check(set(cfg)=={"source_ip","backend_ip","backend_port","backend_host","host_header","accounts","expires","port","imap_host","imap_port","account_usernames","imap_leaf_sha256","protocol_version","append_workers","rate_budget","work_until","drain_until"})
    for name in ("source_ip","backend_ip"):check(ipaddress.ip_address(cfg[name]).version==4)
    now=time.time();check(now<cfg["work_until"]<=now+45*60 and cfg["work_until"]<cfg["drain_until"]<=cfg["work_until"]+15*60 and cfg["drain_until"]<cfg["expires"]<=now+90*60 and 1024<=cfg["port"]<=65535)
    check(len(cfg["accounts"])==2 and len(set(cfg["accounts"]))==2)
    imap.configure_profile(cfg)
    check(cfg["accounts"] and all(re.fullmatch(r"[A-Za-z0-9_-]+",x) for x in cfg["accounts"]))
    check(set(cfg["account_usernames"])==set(cfg["accounts"]) and 1<=cfg["imap_port"]<=65535)
    check(re.fullmatch(r"[A-Za-z0-9.-]+",cfg["imap_host"]) is not None and re.fullmatch(r"[a-f0-9]{64}",cfg["imap_leaf_sha256"]))
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.load_cert_chain("/run/migration/tls.crt","/run/migration/tls.key")
    s=Gateway(("0.0.0.0",cfg["port"]),cfg)
    s.socket=context.wrap_socket(s.socket,server_side=True,do_handshake_on_connect=False)
    # At most four worker sockets; process and firewall have independent TTL.
    while time.time()<cfg["expires"]:s.handle_request()
    s.server_close()
if __name__=="__main__":main()
