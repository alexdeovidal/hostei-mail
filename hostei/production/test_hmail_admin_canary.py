import tempfile,unittest,time
from pathlib import Path
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from hmail_admin_canary import Auth,App,HOST,Denied,distinct_audience,factory
from unittest.mock import patch
class JWK:
 def __init__(self,key):self.key=key
 def get_signing_key_from_jwt(self,token):return self
class Test(unittest.TestCase):
 def setUp(self):
  self.key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
  self.aud="a"*64;self.email="owner@example.invalid";self.sub="12345678-1234-1234-1234-123456789012"
  self.auth=Auth("fixture",self.aud,self.email,self.sub,JWK(self.key.public_key()))
  self.app=App(self.auth,"1"*32,Path("/nonexistent/report.json"))
 def token(self,**changes):
  t=int(time.time());p={"iss":self.auth.issuer,"aud":[self.aud],"email":self.email,"sub":self.sub,"type":"app","iat":t,"nbf":t,"exp":t+300};p.update(changes)
  return jwt.encode(p,self.key,algorithm="RS256",headers={"kid":"fixture"})
 def call(self,token=None,**changes):
  e={"HTTP_HOST":HOST,"REQUEST_METHOD":"GET","PATH_INFO":"/","QUERY_STRING":""}
  if token:e["HTTP_CF_ACCESS_JWT_ASSERTION"]=token
  e.update(changes);out=[]
  b=b"".join(self.app(e,lambda status,headers:out.append((status,dict(headers)))))
  return out[0][0],out[0][1],b
 def test_owner(self):
  st,h,b=self.call(self.token());self.assertEqual(st,"200 OK");self.assertIn(b"HBox AI Admin",b);self.assertIn(b"HBox AI",b);self.assertIn(b"data:image/svg+xml;base64,",b);self.assertEqual(h["Cache-Control"],"no-store");self.assertIn("default-src 'none'",h["Content-Security-Policy"]);self.assertIn("img-src data:",h["Content-Security-Policy"]);self.assertNotIn("https:",h["Content-Security-Policy"])
  self.assertNotIn(b"fixture",b)
 def test_denial(self):
  for token in (None,"bogus",self.token(email="other@example.invalid"),self.token(aud=["b"*64]),self.token(iss="https://other.cloudflareaccess.com"),self.token(sub=""),self.token(type="org"),self.token(exp=1)):
   self.assertEqual(self.call(token)[0],"403 Forbidden")
  for host in ("evil.invalid","admin.hmail.hostei.com.br","hboxai.com","www.hboxai.com","admin.hboxai.com.evil.invalid","admin.hboxai.com:443"):
   self.assertEqual(self.call(self.token(),HTTP_HOST=host,HTTP_X_FORWARDED_HOST=HOST)[0],"403 Forbidden")
  self.assertEqual(HOST,"admin.hboxai.com")
  self.assertEqual(self.call(self.token(),REQUEST_METHOD="POST")[0],"403 Forbidden")
  self.assertEqual(self.call(self.token(),PATH_INFO="/tenant/other")[0],"404 Not Found")
  self.assertEqual(self.call(self.token(),QUERY_STRING="tenant=other")[0],"404 Not Found")
  other=rsa.generate_private_key(public_exponent=65537,key_size=2048)
  p=jwt.decode(self.token(),options={"verify_signature":False});forged=jwt.encode(p,other,algorithm="RS256",headers={"kid":"fixture"})
  self.assertEqual(self.call(forged)[0],"403 Forbidden")
 def test_audience_separation(self):
  self.assertEqual(distinct_audience("a"*64,"b"*64),"a"*64)
  for old in ("a"*64,"","*", "b"*63):
   with self.assertRaises(ValueError):distinct_audience("a"*64,old)
  with patch.dict("os.environ",{"HBOXAI_ACCESS_AUD":"a"*64,"HBOXAI_LEGACY_ACCESS_AUD":"a"*64},clear=True):
   with self.assertRaises(ValueError):factory()
  with patch.dict("os.environ",{"HBOXAI_ACCESS_AUD":"a"*64},clear=True):
   with self.assertRaises(KeyError):factory()
if __name__=="__main__":unittest.main()
