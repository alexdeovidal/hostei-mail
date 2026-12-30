"""Controller-only encrypted receipt store for recent segment metadata.
Public encryption cert only for writes. Separate private recovery holder may
decrypt exact files into RAM to resume; no plaintext file ever written.
"""
import hashlib
import json
import os
import re
import stat
import subprocess
from raw_recent_segments import need,canonical,MAX_OUTPUT

def private_dir(p):
    s=os.lstat(p)
    need(os.path.isabs(p) and os.path.realpath(p)==p and stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700,"store_dir")

def private_read(p,limit):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1 and s.st_size<=limit,"private_file")
        raw=f.read(limit+1);need(len(raw)==s.st_size,"private_read")
        return raw

def write_once(p,raw):
    private_dir(os.path.dirname(p))
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    d=os.open(os.path.dirname(p),os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
    try:os.fsync(d)
    finally:os.close(d)

class Custody:
    def __init__(self,folder,cert,cert_sha):
        private_dir(folder)
        need(re.fullmatch(r"[0-9a-f]{64}",cert_sha) is not None and hashlib.sha256(private_read(cert,65536)).hexdigest()==cert_sha,"recipient_pin")
        self.folder=folder;self.cert=cert
    def path(self,start,kind):
        need(type(start) is int and 0<start<10**12 and kind in ("segment","receipt"),"range_name")
        return os.path.join(self.folder,"%012d.%s.cms"%(start,kind))
    def encrypt(self,start,kind,raw):
        need(isinstance(raw,bytes) and 0<len(raw)<=MAX_OUTPUT,"plaintext_cap")
        q=subprocess.run(["openssl","cms","-encrypt","-binary","-aes-256-gcm","-outform","DER",self.cert],
                         input=raw,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=20)
        need(q.returncode==0 and len(raw)<len(q.stdout)<=MAX_OUTPUT+65536,"encryption")
        write_once(self.path(start,kind),q.stdout)
        return hashlib.sha256(q.stdout).hexdigest()
    def persist_segment(self,start,raw):return self.encrypt(start,"segment",raw)
    def persist_receipt(self,receipt):
        self.encrypt(receipt["start"],"receipt",canonical(receipt));return True
    def recover(self,start,kind,key,expected_cipher_sha=None):
        # Only independent management custody with private key, never on source.
        private_read(key,65536)
        raw=private_read(self.path(start,kind),MAX_OUTPUT+65536)
        if expected_cipher_sha is not None:need(hashlib.sha256(raw).hexdigest()==expected_cipher_sha,"ciphertext_pin")
        q=subprocess.run(["openssl","cms","-decrypt","-binary","-inform","DER","-recip",self.cert,"-inkey",key],
                         input=raw,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=20)
        need(q.returncode==0 and 0<len(q.stdout)<=MAX_OUTPUT,"decrypt")
        obj=json.loads(q.stdout.decode("ascii"));need(canonical(obj)==q.stdout,"canonical_payload")
        return obj
