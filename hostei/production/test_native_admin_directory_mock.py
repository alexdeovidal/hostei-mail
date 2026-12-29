import unittest,copy
from datetime import datetime,timezone,timedelta
from native_admin_directory_mock import DirectoryFixture,NativeRouteGate
class Test(unittest.TestCase):
 def setUp(self):
  self.d=DirectoryFixture(["admin.fixture.invalid"],b"a"*32)
  self.t="1"*32;self.i="2"*32
  self.p={"tenant":self.t,"installation":self.i,"url":"https://admin.fixture.invalid/admin/","observed":datetime.now(timezone.utc).isoformat(),"checks":{k:True for k in ("canonical_trusted_host","native_admin_available","private_gateway_mfa","origin_not_public_admin","admin_api_restricted","customer_protocols_unchanged","owner_authorized")}}
 def test_route(self):
  self.d.register(self.p,self.d.sign(self.p))
  self.assertEqual(self.d.resolve("master",self.t,self.i),self.p["url"])
  for role,t,i in (("viewer",self.t,self.i),("master","3"*32,self.i),("operador",self.t,"4"*32)):
   with self.assertRaises(NativeRouteGate):self.d.resolve(role,t,i)
 def test_invalid(self):
  for url in ("http://admin.fixture.invalid/admin","https://else.invalid/admin/","https://admin.fixture.invalid/login","https://admin.fixture.invalid/admin/?token=x","https://admin.fixture.invalid/admin/#x","https://user@admin.fixture.invalid/admin/"):
   p=dict(self.p,url=url)
   with self.assertRaises(NativeRouteGate):self.d.register(p,self.d.sign(p))
  p=copy.deepcopy(self.p);p["checks"]["private_gateway_mfa"]=False
  with self.assertRaises(NativeRouteGate):self.d.register(p,self.d.sign(p))
  p=dict(self.p,observed=(datetime.now(timezone.utc)-timedelta(days=2)).isoformat())
  with self.assertRaises(NativeRouteGate):self.d.register(p,self.d.sign(p))
  with self.assertRaises(NativeRouteGate):self.d.register(self.p,"0"*64)
if __name__=="__main__":unittest.main()
