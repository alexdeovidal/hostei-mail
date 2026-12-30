"""No network: exact protocol response fixtures and failure gates."""
import hashlib
import io
import json
import os
import tempfile
import time
import unittest
from urllib.parse import urlsplit
from raw_b2_transport import B2, Scope, Hold, CHUNK, official, Deadline

class Gate:
    def __init__(self):
        self.largest = 0
        self.bytes = 0
    def check(self):
        return 2
    def pace(self, n=0):
        self.largest=max(self.largest,n); self.bytes+=n

class Response(io.BytesIO):
    def __init__(self, data, headers=None):
        super().__init__(data)
        self.headers=headers or {}

class Store:
    def __init__(self, scope):
        self.scope=scope
        self.role=None
        self.rows={}
        self.payload={}
        self.puts=0
        self.maxread=0
        self.bad_caps=False
        self.bad_tamper=False
        self.bad_lock=False
        self.bad_redirect=False
        self.bad_ack=False
        self.changed_after_get=False
    def response(self, obj):
        return Response(json.dumps(obj).encode())
    def open(self, request, timeout):
        u=urlsplit(request.full_url); path=u.path
        if path.endswith("b2_authorize_account"):
            caps=["listFiles","writeFiles"] if self.role=="writer" else ["listFiles","readFiles","readFileRetentions"]
            if self.bad_caps: caps.append("deleteFiles")
            return self.response({"apiInfo":{"storageApi":{"allowed":{"capabilities":caps,"buckets":[{"id":self.scope.bucket_id,"name":self.scope.bucket}],"namePrefix":self.scope.prefix},"apiUrl":"https://api123.backblazeb2.com","downloadUrl":"https://f123.backblazeb2.com"}},"applicationKeyExpirationTimestamp":self.scope.expires*1000+1000,"authorizationToken":"fixture-token"})
        if path.endswith("b2_list_file_versions"):
            req=json.loads(request.data)
            assert req["bucketId"]==self.scope.bucket_id
            return self.response({"files":[x for k,y in self.rows.items() if k.startswith(req["prefix"]) for x in y],"nextFileName":None,"nextFileId":None})
        if path.endswith("b2_get_upload_url"):
            assert self.role=="writer"
            return self.response({"bucketId":self.scope.bucket_id,"uploadUrl":"https://bad.example/b2api/v4/b2_upload_file/a" if self.bad_redirect else "https://pod-031-2036-03.backblaze.com/b2api/v4/b2_upload_file/a","authorizationToken":"fixture-upload-token"})
        if "/b2_upload_file/" in path:
            assert self.role=="writer"
            self.puts+=1
            h={k.lower():v for k,v in request.header_items()}
            data=bytearray()
            while True:
                piece=request.data.read(2*CHUNK); self.maxread=max(self.maxread,len(piece))
                if not piece:break
                data.extend(piece)
            row={"bucketId":self.scope.bucket_id,"fileName":h["x-bz-file-name"],"action":"upload","contentLength":len(data),"contentSha1":hashlib.sha1(data).hexdigest(),"serverSideEncryption":{"mode":"SSE-B2"},"fileId":"version-test-"+str(self.puts),"fileRetention":{"isClientAuthorizedToRead":True,"value":{"mode":"compliance","retainUntilTimestamp":self.scope.retention_ms}}}
            self.rows.setdefault(row["fileName"],[]).append(row); self.payload[row["fileName"]]=bytes(data)
            if self.bad_ack: raise OSError("synthetic commit-before-ACK")
            return self.response(row)
        if path.endswith("b2_download_file_by_id"):
            assert self.role=="reader"
            row=next(x for arr in self.rows.values() for x in arr if "fileId="+x["fileId"]==u.query)
            data=self.payload[row["fileName"]]
            if self.bad_tamper: data=b"x"+data[1:]
            lock=row["fileRetention"]["value"]
            h={"X-Bz-File-Id":row["fileId"],"X-Bz-File-Name":row["fileName"],
               "X-Bz-Content-Sha1":row["contentSha1"],"X-Bz-File-Retention-Mode":lock["mode"],
               "X-Bz-File-Retention-Retain-Until-Timestamp":str(lock["retainUntilTimestamp"])}
            if self.changed_after_get:
                self.rows[row["fileName"]].append(dict(row,fileId="version-duplicate"))
            return Response(data,h)
        raise AssertionError("unexpected fake route")

class Transport(unittest.TestCase):
    def setUp(self):
        expire=int(time.time())+1800
        self.scope=Scope("synthetic-safe-bucket","a"*24,"raw/"+"b"*32+"/"+"c"*32+"/",expire,expire*1000+30*86400*1000)
        self.creds={"key_id":"fake","application_key":"fake","expirationTimestamp":expire*1000+1000}
        self.store=Store(self.scope)
        self.gate=Gate()
        self.fp=tempfile.TemporaryFile()
        # TemporaryFile is unlinked (nlink 0), use explicit private file instead.
        self.fp.close()
        self.temp=tempfile.TemporaryDirectory()
        name=os.path.join(self.temp.name,"cipher.bin")
        fd=os.open(name,os.O_CREAT|os.O_EXCL|os.O_RDWR,0o600)
        self.fp=os.fdopen(fd,"w+b")
        payload=b"synthetic ciphertext fixture"*(CHUNK//13)
        self.fp.write(payload);self.fp.flush();self.fp.seek(0)
        digest=hashlib.sha256(payload).hexdigest()
        self.receipt={"key":self.scope.object_key(digest),"sha256":digest,"sha1":hashlib.sha1(payload).hexdigest(),"bytes":len(payload)}
    def tearDown(self):
        self.fp.close();self.temp.cleanup()
    def b(self,role):
        self.store.role=role
        return B2(self.creds,role,self.scope,self.gate,opener=self.store)
    def upload(self):
        self.fp.seek(0)
        return self.b("writer").upload_once(self.receipt,self.fp)
    def test_stream_and_independent_readback(self):
        v=self.upload()
        proof=self.b("reader").prove(self.receipt,v)
        self.assertEqual(proof["sha256"],self.receipt["sha256"])
        self.assertEqual(self.store.puts,1);self.assertLessEqual(self.store.maxread,CHUNK)
        self.assertLessEqual(self.gate.largest,CHUNK)
    def test_commit_before_ack_reconcile_read_only(self):
        self.store.bad_ack=True
        with self.assertRaises(Hold):self.upload()
        self.assertEqual(self.store.puts,1)
        self.b("reader").prove(self.receipt)
        with self.assertRaises(Hold):self.upload()
        self.assertEqual(self.store.puts,1)
    def test_no_version_no_retry(self):
        with self.assertRaises(Hold):self.b("reader").prove(self.receipt)
        self.assertEqual(self.store.puts,0)
    def test_corrupt_ciphertext(self):
        self.upload();self.store.bad_tamper=True
        with self.assertRaises(Hold):self.b("reader").prove(self.receipt)
    def test_short_retention(self):
        self.upload()
        self.store.rows[self.receipt["key"]][0]["fileRetention"]["value"]["retainUntilTimestamp"]-=1
        with self.assertRaises(Hold):self.b("reader").prove(self.receipt)
    def test_changed_during_readback(self):
        self.upload();self.store.changed_after_get=True
        with self.assertRaises(Hold):self.b("reader").prove(self.receipt)
    def test_scope_and_role_negatives(self):
        self.store.bad_caps=True
        with self.assertRaises(Hold):self.b("writer")
        self.store.bad_caps=False
        with self.assertRaises(Hold):self.b("writer").prove(self.receipt)
        with self.assertRaises(Hold):self.b("reader").upload_once(self.receipt,self.fp)
        with self.assertRaises(Hold):self.b("reader").versions("raw/other/")
    def test_bad_upload_host(self):
        self.store.bad_redirect=True
        with self.assertRaises(Hold):self.upload()
        self.assertEqual(self.store.puts,0)
    def test_unsafe_ciphertext_mode(self):
        os.fchmod(self.fp.fileno(),0o644)
        with self.assertRaises(Hold):self.upload()
        self.assertEqual(self.store.puts,0)
    def test_deadline_and_retention_config(self):
        with self.assertRaises(Hold):Deadline(601,int(time.time())+5)
        with self.assertRaises(Hold):Scope("synthetic-safe-bucket","a"*24,self.scope.prefix,self.scope.expires,self.scope.retention_ms-1)
        with self.assertRaises(Hold):official("http://f123.backblazeb2.com","download")

if __name__=="__main__": unittest.main()
