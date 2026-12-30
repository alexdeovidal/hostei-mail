"""Synthetic entry point. No operator paths, credentials, recipients or network."""
import copy,hashlib,io,os,pathlib,resource,shutil,stat,subprocess,tempfile
import raw_mail_backup_lab as m

def reject(fn,why):
    try:fn()
    except (m.Stop,OSError,sqlite_error()):pass
    else:raise AssertionError("expected rejection: "+why)
def sqlite_error():
    import sqlite3
    return sqlite3.Error

def fixture_key(folder,name):
    key=os.path.join(folder,name+".key");cert=os.path.join(folder,name+".crt")
    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=synthetic-recovery","-keyout",key,"-out",cert],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
    os.chmod(key,0o600);os.chmod(cert,0o600)
    return key,cert,hashlib.sha256(open(cert,"rb").read()).hexdigest()

def mkdir(p):
    os.mkdir(p,0o700);return p

def file(p,size,seed):
    block=(seed*max(1,4096//len(seed)))[:4096]
    with open(p,"wb") as f:
        remaining=size
        while remaining:
            n=min(m.MIB,remaining);b=(block*((n+len(block)-1)//len(block)))[:n];f.write(b);remaining-=n
    os.chmod(p,0o640)
    os.utime(p,ns=(1700000000000000123,1700000000000000123))

def compare(a,b):
    def tree(p):
        out={}
        root=m.rootfd(p)
        try:
            for r in m.walk(root):
                digest=None
                if r[1]=="f":
                    with m.parentfd(root,r[0]) as (d,n):
                        f=os.open(n,m.OPEN_FILE,dir_fd=d)
                        with os.fdopen(f,"rb") as inp:
                            h=hashlib.sha256()
                            while True:
                                chunk=inp.read(m.CHUNK)
                                if not chunk:break
                                h.update(chunk)
                            digest=h.hexdigest()
                out[r[0]]=(r[1],r[4] if r[1]=="f" else None,r[5],r[7],r[8],r[9],digest)
            return out
        finally:os.close(root)
    assert tree(a)==tree(b),"independent source/restored tree mismatch"
    return len(tree(a))

def bad_receipt(folder,r,offset):
    p=os.path.join(folder,r["name"])
    with open(p,"r+b") as f:
        f.seek(offset);x=f.read(1);f.seek(offset);f.write(bytes([x[0]^1]))
    modified=dict(r)
    with open(p,"rb") as f:modified["sha256"]=m.sha_file(f,r["stored_bytes"])
    return modified

def crypto_probe(cert,pin,key):
    with m.keyfile(cert,pin) as cfd:
        wrapped=m.wrap(cfd,b"K"*32)
        # Explicit OAEP SHA256/MGF1 must roundtrip; no fallback.
        enc=subprocess.run(["openssl","cms","-encrypt","-binary","-stream","-outform","DER","-aes256","-recip","/proc/self/fd/"+str(cfd)]+m.CMSOAEP,input=b"synthetic-algorithm-probe",stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,pass_fds=(cfd,),check=True)
    with m.keyfile(key,private=True) as pfd:
        assert m.unwrap(pfd,wrapped)==b"K"*32
        dec=subprocess.run(["openssl","cms","-decrypt","-binary","-inform","DER","-inkey","/proc/self/fd/"+str(pfd)],input=enc.stdout,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,pass_fds=(pfd,),check=True)
        assert dec.stdout==b"synthetic-algorithm-probe"
    desc=subprocess.run(["openssl","cms","-cmsout","-print","-inform","DER"],input=enc.stdout,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True).stdout.lower()
    assert b"rsaesoaep" in desc and b"aes-256-cbc" in desc and b"mgf1" in desc and desc.count(b"sha256")>=2,"CMS algorithm not explicit"
    print("PASS exact CMS RSA-OAEP SHA256/MGF1-SHA256 AES256-CBC and independent HMAC key wrap",flush=True)

def main():
    assert os.getenv("GITHUB_ACTIONS")=="true","CI fixture only"
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="hostei-synthetic-raw-") as work:
        root=mkdir(os.path.join(work,"source"));enc=mkdir(os.path.join(work,"encrypted"));rec=mkdir(os.path.join(work,"recovery"))
        key,cert,pin=fixture_key(rec,"right");wrong,_,_=fixture_key(rec,"wrong");crypto_probe(cert,pin,key)
        # Two synthetic Maildirs incl empty directories and metadata. Identical
        # MIME in distinct path/flags stays two messages (no dedupe).
        a=mkdir(os.path.join(root,"mailbox-a"));b=mkdir(os.path.join(root,"mailbox-b"))
        for x in (a,b):
            for n in ("cur","new","tmp",".Empty"):
                mkdir(os.path.join(x,n))
        file(os.path.join(a,"cur","large:2,Sa"),105*m.MIB,b"synthetic-large-")
        file(os.path.join(b,"new","medium"),62*m.MIB,b"synthetic-medium-")
        file(os.path.join(a,"new","duplicate"),8192,b"Subject: duplicate\r\n\r\n")
        file(os.path.join(b,"cur","duplicate:2,F"),8192,b"Subject: duplicate\r\n\r\n")
        file(os.path.join(a,"dovecot-keywords"),18,b"0 customer\n")
        file(os.path.join(b,"subscriptions"),12,b"INBOX\n.Empty\n")
        file(os.fsencode(a)+b"/cur/utf8-\xc3\xa7:2,R",2048,b"synthetic")
        # Non-UTF8 path byte is preserved on POSIX, never decoded as Unicode.
        file(os.fsencode(b)+b"/cur/raw-\xff:2,S",2048,b"opaque filename")
        for p,dirs,files in os.walk(root,topdown=False):
            os.utime(p,ns=(1700000001000000123,1700000001000000123))
        index=os.path.join(work,"index.sqlite");sid,count=m.snapshot(root,index)
        # Explicit oversize refusal at smaller limit; no truncation.
        too_small=mkdir(os.path.join(work,"too-small"))
        reject(lambda:list(m.export_shards(root,index,sid,too_small,cert,pin,64*m.MIB)),"oversize")
        # Wrong certificate pin must refuse before encrypted staging.
        reject(lambda:list(m.export_shards(root,index,sid,enc,cert,"0"*64)),"wrong certificate")
        # Simulate interruption after first shard independently read back. Its
        # original random ciphertext is pinned and may not be regenerated.
        g=m.export_shards(root,index,sid,enc,cert,pin,128*m.MIB)
        first=next(g);g.close()
        remote=mkdir(os.path.join(rec,"reader-ciphertext"))
        shutil.copyfile(os.path.join(enc,first["name"]),os.path.join(remote,first["name"]))
        os.chmod(os.path.join(remote,first["name"]),0o600)
        def reader_proof(r):
            if r!=first:return False
            p=os.path.join(remote,r["name"])
            with open(p,"rb") as f:
                return os.stat(p).st_size==r["stored_bytes"] and m.sha_file(f,r["stored_bytes"])==r["sha256"]
        assert reader_proof(first)
        # Fixture-only removal of its exact local scratch after separate readback.
        os.unlink(os.path.join(enc,first["name"]))
        reject(lambda:list(m.export_shards(root,index,sid,enc,cert,pin,128*m.MIB,[first])),"resume needs reader")
        reject(lambda:list(m.export_shards(root,index,sid,enc,cert,pin,128*m.MIB,[first],lambda _:False)),"resume no proof")
        wrong_plan=dict(first,records=first["records"]+1)
        reject(lambda:list(m.export_shards(root,index,sid,enc,cert,pin,128*m.MIB,[wrong_plan],lambda _:True)),"resume mismatch")
        new=list(m.export_shards(root,index,sid,enc,cert,pin,128*m.MIB,[first],reader_proof))
        assert new and not os.path.exists(os.path.join(enc,first["name"])) and reader_proof(first)
        for r in new:
            shutil.copyfile(os.path.join(enc,r["name"]),os.path.join(remote,r["name"]))
            os.chmod(os.path.join(remote,r["name"]),0o600)
        receipts=[first]+new;enc=remote
        closure=m.source_closure(root,index,sid,receipts,128*m.MIB)
        assert closure["records"]==count and closure["files"]==8 and closure["shards"]==len(receipts) and closure["source_unchanged"] is True
        assert closure["logical_file_bytes"]==105*m.MIB+62*m.MIB+2*8192+18+12+2*2048
        reject(lambda:m.source_closure(root,index,sid,receipts[:1],128*m.MIB),"closure short")
        reject(lambda:m.source_closure(root,index,sid,[wrong_plan]+new,128*m.MIB),"closure mismatch")
        print("PASS interrupted prefix, independent ciphertext proof/no regeneration, exact closure records/files/bytes",flush=True)
        # Separate metadata key and authenticated encrypted closure; payload in RAM only.
        meta=mkdir(os.path.join(work,"metadata-encrypted"));mkey,mcert,mpin=fixture_key(rec,"metadata")
        payload=m.canon({"source":closure,"receipts":receipts})
        reject(lambda:m.seal_manifest_bytes(payload,meta,sid,cert,pin,pin),"recipient not separated")
        mr=m.seal_manifest_bytes(payload,meta,sid,mcert,mpin,pin)
        assert os.listdir(meta)==["closure.hmeta"]
        assert m.open_manifest_bytes(meta,mr,sid,mpin,pin,mkey)==payload
        reject(lambda:m.open_manifest_bytes(meta,mr,sid,mpin,pin,key),"wrong metadata key")
        changed=bad_receipt(meta,mr,mr["stored_bytes"]-1)
        reject(lambda:m.open_manifest_bytes(meta,changed,sid,mpin,pin,mkey),"metadata HMAC")
        bad_receipt(meta,mr,mr["stored_bytes"]-1)
        print("PASS separate metadata recovery, RAM manifest, wrong key/tag denied",flush=True)
        assert len(receipts)>=2 and all(0<r["stored_bytes"]<=128*m.MIB for r in receipts)
        assert sum(r["records"] for r in receipts)==count
        assert sorted(os.listdir(enc))==sorted(r["name"] for r in receipts)
        # Ciphertext contains no raw fixture names/body. Search via bounded chunks.
        for r in receipts:
            with open(os.path.join(enc,r["name"]),"rb") as f:
                tail=b""
                while True:
                    x=f.read(m.CHUNK)
                    if not x:break
                    z=tail+x
                    assert b"synthetic-large-" not in z and b"mailbox-a" not in z
                    tail=z[-64:]
        target=os.path.join(rec,"restored")
        out=m.restore_shards(enc,receipts,sid,pin,key,target,os.path.join(rec,"restore.sqlite"))
        assert out=={"snapshot":sid,"records":count,"verified":True}
        assert compare(root,target)==count
        print("PASS encrypted streaming shards=%d records=%d bytes=%d; independent exact source/restore paths, MIME digests, multiplicity, flags, modes, ns mtime"% (len(receipts),count,sum(r["stored_bytes"] for r in receipts)),flush=True)
        # Wrong private key, omitted or duplicate shard sequence fail closed.
        reject(lambda:m.restore_shards(enc,receipts,sid,pin,wrong,os.path.join(rec,"wrong"),os.path.join(rec,"wrong.sqlite")),"wrong key")
        assert os.listdir(os.path.join(rec,"wrong"))==[]
        reject(lambda:m.restore_shards(enc,receipts[:1],sid,pin,key,os.path.join(rec,"missing"),os.path.join(rec,"missing.sqlite")),"missing shard")
        reject(lambda:m.restore_shards(enc,[receipts[0],receipts[0]],sid,pin,key,os.path.join(rec,"duplicate"),os.path.join(rec,"duplicate.sqlite")),"duplicate shard")
        # First verify original immutable digest rejects tamper. Then recompute
        # untrusted receipt SHA to exercise independent EtM rejection before decrypt.
        r=receipts[0];cipher=os.path.join(enc,r["name"])
        pos=r["stored_bytes"]//2;changed=bad_receipt(enc,r,pos)
        reject(lambda:m.restore_shards(enc,receipts,sid,pin,key,os.path.join(rec,"tamper-hash"),os.path.join(rec,"tamper-hash.sqlite")),"ciphertext hash")
        reject(lambda:m.restore_shards(enc,[changed]+receipts[1:],sid,pin,key,os.path.join(rec,"tamper-mac"),os.path.join(rec,"tamper-mac.sqlite")),"ciphertext HMAC")
        assert os.listdir(os.path.join(rec,"tamper-mac"))==[]
        bad_receipt(enc,r,pos)
        changed=bad_receipt(enc,r,r["stored_bytes"]-1)
        reject(lambda:m.restore_shards(enc,[changed]+receipts[1:],sid,pin,key,os.path.join(rec,"tag"),os.path.join(rec,"tag.sqlite")),"tag HMAC")
        assert os.listdir(os.path.join(rec,"tag"))==[]
        bad_receipt(enc,r,r["stored_bytes"]-1)
        # Path/traversal validation exercises the actual parser before writes.
        db=m.newdb(os.path.join(rec,"traversal.sqlite"));stage=mkdir(os.path.join(rec,"traversal"));fd=m.rootfd(stage)
        try:
            row=(b"../outside","f",1,1,0,1,1,0o600,os.geteuid(),os.getegid(),1)
            reject(lambda:m.restore_frame(fd,db,io.BytesIO(hashlib.sha256(b"").digest()),m.canon(m.record(row)),m.MIB),"traversal frame")
            assert os.listdir(stage)==[] and not os.path.exists(os.path.join(rec,"outside"))
            row=(b"one","f",1,2,0,1,1,0o600,os.geteuid(),os.getegid(),1)
            with db:m.restore_frame(fd,db,io.BytesIO(hashlib.sha256(b"").digest()),m.canon(m.record(row)),m.MIB)
            reject(lambda:m.restore_frame(fd,db,io.BytesIO(hashlib.sha256(b"").digest()),m.canon(m.record(row)),m.MIB),"duplicate path")
            assert os.listdir(stage)==["one"]
        finally:db.close();os.close(fd)
        # Snapshot mutation before and after first shard publication is never silently accepted.
        drift=mkdir(os.path.join(work,"drift"))
        g=m.export_shards(root,index,sid,drift,cert,pin,128*m.MIB);next(g)
        with open(os.path.join(b,"new","medium"),"ab") as f:f.write(b"changed")
        reject(lambda:list(g),"source changed after first shard")
        reject(lambda:m.source_closure(root,index,sid,receipts,128*m.MIB),"closure changed source")
        reject(lambda:list(m.export_shards(root,index,sid,mkdir(os.path.join(work,"changed")),cert,pin,128*m.MIB)),"source changed before shard")
        linkroot=mkdir(os.path.join(work,"links"))
        os.symlink(os.path.join(root,"mailbox-a"),os.path.join(linkroot,"bad"))
        reject(lambda:m.snapshot(linkroot,os.path.join(work,"symlink.sqlite")),"symlink")
        os.unlink(os.path.join(linkroot,"bad"))
        file(os.path.join(linkroot,"one"),12,b"data")
        os.link(os.path.join(linkroot,"one"),os.path.join(linkroot,"two"))
        reject(lambda:m.snapshot(linkroot,os.path.join(work,"hardlink.sqlite")),"unproven hardlink")
        print("PASS wrong cert/key, missing/duplicate shard, traversal/duplicate path, tampered hash/cipher/tag predecrypt, source mutation, symlink/hardlink fail closed",flush=True)
        peak=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        assert peak<128*1024,"fixture process unexpectedly high RSS"
        print("PASS source fixture bytes > 167MiB, Python peak RSS KiB=%d; no plaintext archive spool"%peak,flush=True)
if __name__=="__main__":main()
