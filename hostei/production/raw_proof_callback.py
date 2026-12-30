"""Job-only mTLS callback protocol candidate. No default live binding or config.
Only opaque ciphertext intent metadata is transmitted; no mail/auth secret.
Deployment requires explicit approved source IP, exact endpoint/port, mTLS
two leaf certs, bounded TTL, firewall and independent custody.
"""
import hashlib
import http.client
import http.server
import ipaddress
import json
import os
import re
import socket
import ssl
import stat
import time
from raw_b2_transport import Hold,require,HEX,MAX_SHARD
from raw_shard_journal import canonical,packer_receipt,verify_signature,check_statement

MAX_BODY=16384
MAX_REPLY=16384
PROOF_PATH="/v1/proof"
STATUS_PATH="/v1/status"


def private_file(path):
    st=os.lstat(path)
    require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and
            stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1,"tls_file")


def leaf_pin(path):
    private_file(path)
    with open(path,"r",encoding="ascii") as f:
        pem=f.read(65537)
    require(len(pem)<=65536 and pem.count("-----BEGIN CERTIFICATE-----")==1 and
            pem.count("-----END CERTIFICATE-----")==1 and "PRIVATE KEY" not in pem,"tls_cert")
    try:der=ssl.PEM_cert_to_DER_cert(pem)
    except Exception:raise Hold("tls_cert")
    return hashlib.sha256(der).hexdigest()


def tls_context(server,certificate,key,peer_certificate,own_pin,peer_pin):
    require(HEX.fullmatch(own_pin) and HEX.fullmatch(peer_pin) and own_pin!=peer_pin,"tls_pins")
    require(leaf_pin(certificate)==own_pin and leaf_pin(peer_certificate)==peer_pin,"tls_pin")
    private_file(key)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    # No system CA fallback; trust only independently pinned exact peer leaf.
    if hasattr(ctx,"minimum_version"):
        ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    else:
        ctx.options |= ssl.OP_NO_SSLv2|ssl.OP_NO_SSLv3|ssl.OP_NO_TLSv1|ssl.OP_NO_TLSv1_1
    ctx.verify_mode=ssl.CERT_REQUIRED
    if not server:ctx.check_hostname=True
    ctx.load_verify_locations(cafile=peer_certificate)
    ctx.load_cert_chain(certificate,key)
    return ctx


def exact_intent(plan,i):
    require(isinstance(i,dict) and set(i)=={"schema","plan","sequence","kind","packer","transport"} and
            i["schema"]==1 and i["plan"]==plan.id and type(i["sequence"]) is int and
            0<=i["sequence"]<100000 and i["kind"] in ("shard","closure"),"intent_scope")
    r=plan.scope.receipt(i["transport"])
    p=i["packer"]
    if i["kind"]=="shard":
        packer_receipt(plan,p)
        require(p["sequence"]==i["sequence"],"sequence")
    else:
        require(isinstance(p,dict) and set(p)=={"schema","snapshot","plain_bytes","stored_bytes","sha256","name","manifest_sha256"} and
                p["schema"]==1 and p["snapshot"]==plan.p["snapshot"] and p["name"]=="closure.hmeta" and
                type(p["plain_bytes"]) is int and 0<p["plain_bytes"]<=4*1024*1024 and
                HEX.fullmatch(p["manifest_sha256"]),"closure_scope")
    require(p["stored_bytes"]==r["bytes"] and p["sha256"]==r["sha256"],"intent_transport")
    require(len(canonical(i))<=MAX_BODY,"intent_cap")
    return i


def closure_sink(directory):
    """Only one immutable encrypted metadata file, never shard bodies."""
    from raw_shard_journal import private_dir
    private_dir(directory)
    require(os.path.isabs(directory) and os.path.realpath(directory)==directory,"closure_directory")
    path=os.path.join(directory,"closure.hmeta")
    fd=os.open(path,os.O_EXCL|os.O_CREAT|os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        dfd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(dfd)
        finally:os.close(dfd)
        return os.fdopen(fd,"wb")
    except Exception:
        os.close(fd);raise


class ProofServer(http.server.HTTPServer):
    """Single in-flight request; no reverse proxy or arbitrary command execution.
    Process must be launched in its own systemd unit with independent rollback
    timer limiting lifetime/port/firewall and credentials to exact job scope.
    """
    allow_reuse_address=False
    def __init__(self,address,source_ip,plan,ctx,client_pin,journal,reader_factory,closure_directory=None):
        require(type(address[1]) is int and 0<=address[1]<=65535,"listen_port")
        self.source=str(ipaddress.IPv4Address(source_ip))
        self.plan=plan;self.ctx=ctx;self.pin=client_pin
        self.journal=journal;self.reader_factory=reader_factory;self.closure_directory=closure_directory
        self.accepted=0;self.denied=0
        self.timeout=1
        super().__init__(address,Handler)
        self.socket.settimeout(1)
    def alive(self):
        require(time.time()<self.plan.p["deadline"],"expired")
    def get_request(self):
        sock,peer=self.socket.accept()
        secure=None
        try:
            self.alive()
            require(peer[0]==self.source,"source_ip")
            sock.settimeout(5)
            secure=self.ctx.wrap_socket(sock,server_side=True)
            require(hashlib.sha256(secure.getpeercert(binary_form=True)).hexdigest()==self.pin,"client_pin")
            secure.settimeout(15)
            self.accepted+=1
            return secure,peer
        except Exception:
            self.denied+=1
            if secure is not None:secure.close()
            else:sock.close()
            raise OSError("denied")
    def handle_error(self,*args):
        # Never emit address, request line, headers or exception trace.
        self.denied+=1
    def serve_bounded(self):
        while time.time()<self.plan.p["deadline"]:
            self.handle_request()


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version="HTTP/1.0"
    server_version="RawProof"
    sys_version=""
    def log_message(self,*args):pass
    def reply(self,status,data):
        payload=canonical(data)
        require(len(payload)<=MAX_REPLY,"reply_cap")
        self.send_response(status)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(payload)))
        self.send_header("Cache-Control","no-store")
        self.send_header("Connection","close")
        self.end_headers();self.wfile.write(payload)
    def forbidden(self):
        self.reply(405,{"status":"DENIED"})
    def do_GET(self):self.forbidden()
    def do_HEAD(self):self.forbidden()
    def do_PUT(self):self.forbidden()
    def do_DELETE(self):self.forbidden()
    def do_PATCH(self):self.forbidden()
    def do_OPTIONS(self):self.forbidden()
    def do_POST(self):
        status=400;answer={"status":"HOLD"}
        try:
            self.server.alive()
            require(self.path in (PROOF_PATH,STATUS_PATH),"path")
            require(self.headers.get_all("Content-Length") and len(self.headers.get_all("Content-Length"))==1 and
                    not self.headers.get("Transfer-Encoding") and not self.headers.get("Expect") and
                    self.headers.get("Content-Type")=="application/json","request_headers")
            length=int(self.headers["Content-Length"])
            require(0<length<=MAX_BODY,"request_size")
            body=self.rfile.read(length)
            require(len(body)==length,"body_length")
            i=json.loads(body.decode("ascii"))
            require(canonical(i)==body,"request_canonical")
            exact_intent(self.server.plan,i)
            if self.path==STATUS_PATH or self.server.journal.has_attempt(i):
                # No B2 client instantiation, auth, list or GET on status path.
                proof=self.server.journal.lookup_only(i)
            else:
                # Reader factory is custodian-owned and can create only reader permissions.
                reader=self.server.reader_factory()
                require(reader.role=="reader","reader_only")
                if i["kind"]=="closure" and self.server.closure_directory is not None:
                    with closure_sink(self.server.closure_directory) as sink:
                        proof=self.server.journal.prove_once(i,reader,restore_sink=sink)
                else:
                    proof=self.server.journal.prove_once(i,reader)
            self.server.alive()
            answer={"status":"VERIFIED","proof":proof};status=200
        except Exception:
            self.server.denied+=1
        self.reply(status,answer)


class ProofClient:
    def __init__(self,host,port,plan,ctx,server_pin,signing_pub):
        self.host=str(ipaddress.IPv4Address(host))
        require(type(port) is int and 1<=port<=65535,"connect_port")
        self.port=port;self.plan=plan;self.ctx=ctx
        self.pin=server_pin;self.pub=signing_pub

    def _round(self,path,intent,seconds):
        require(path in (PROOF_PATH,STATUS_PATH) and type(seconds) is int and 1<=seconds<=600,
                "callback_window")
        exact_intent(self.plan,intent)
        deadline=min(time.time()+seconds,self.plan.p["deadline"])
        require(time.time()<deadline,"expired")
        conn=http.client.HTTPSConnection(self.host,self.port,timeout=min(5,deadline-time.time()),context=self.ctx)
        try:
            conn.connect()
            # Certificate and hostname are verified by TLS; additionally pin exact leaf
            # BEFORE sending any metadata.
            require(hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()==self.pin,"server_pin")
            require(time.time()<deadline,"expired")
            conn.sock.settimeout(max(0.1,deadline-time.time()))
            raw=canonical(intent)
            conn.request("POST",path,body=raw,headers={"Content-Type":"application/json","Content-Length":str(len(raw)),"Connection":"close"})
            r=conn.getresponse()
            require(r.status==200 and r.getheader("Content-Type")=="application/json" and
                    r.getheader("Content-Length") is not None and int(r.getheader("Content-Length"))<=MAX_REPLY,
                    "callback_denied")
            body=r.read(MAX_REPLY+1)
            require(len(body)<=MAX_REPLY and time.time()<=deadline,"callback_deadline")
            answer=json.loads(body.decode("ascii"))
            require(canonical(answer)==body and set(answer)=={"status","proof"} and answer["status"]=="VERIFIED","callback_format")
            check_statement(self.plan,intent,verify_signature(self.plan,answer["proof"],self.pub))
            return answer["proof"]
        except Hold:raise
        except Exception:raise Hold("callback_transport_uncertain")
        finally:conn.close()

    def request_once(self,intent,seconds=600):
        return self._round(PROOF_PATH,intent,seconds)

    def reconcile_status_once(self,intent,seconds=15):
        """Only status lookup, never initiating/retrying a reader GET."""
        return self._round(STATUS_PATH,intent,seconds)
