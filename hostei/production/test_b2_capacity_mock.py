import unittest,sqlite3,datetime as dt
from provisioning_pool_mock import MockCustodian,GateError,now
from b2_capacity_mock import Capacity
class Test(unittest.TestCase):
 def test_quota(self):
  db=sqlite3.connect(":memory:",isolation_level=None);c=MockCustodian(b"x"*32);cap=Capacity(db,c)
  r={"account":"1"*32,"receipt":"2"*32,"limit":100,"existing":93,"reserve":3,"observed":now().isoformat()}
  s=c.sign(r);self.assertTrue(cap.reserve(r,s,"3"*32,1));self.assertTrue(cap.reserve(r,s,"3"*32,1))
  self.assertTrue(cap.reserve(r,s,"4"*32,1))
  with self.assertRaises(GateError):cap.reserve(r,s,"5"*32,1)
  r2=dict(r,existing=97)
  with self.assertRaises(GateError):cap.reserve(r2,c.sign(r2),"6"*32,1)
  stale=dict(r,observed=(now()-dt.timedelta(days=2)).isoformat())
  with self.assertRaises(GateError):cap.reserve(stale,c.sign(stale),"7"*32,1)
  with self.assertRaises(GateError):cap.reserve(r,"0"*64,"8"*32,1)
if __name__=="__main__":unittest.main()
