"""Offline capacity planner. Transactional planned bucket pairs; no B2 or live keys."""
import datetime as dt
import sqlite3
from provisioning_pool_mock import need, datetime_of, now, digest, ID
class Capacity:
 def __init__(self,db,custodian):
  self.db=db;self.custodian=custodian
  self.db.execute("CREATE TABLE IF NOT EXISTS bucket_plans(id TEXT PRIMARY KEY,receipt TEXT,pairs INTEGER, request TEXT)")
 def reserve(self,receipt,sig,request,pairs):
  self.custodian.verify(receipt,sig)
  need(set(receipt)=={"account","limit","existing","reserve","observed","receipt"},"bucket_receipt_fields")
  need(all(isinstance(receipt[k],str) and ID.fullmatch(receipt[k]) for k in ("account","receipt")),"opaque_account")
  need(isinstance(request,str) and ID.fullmatch(request),"opaque_request")
  need(all(type(receipt[k]) is int for k in ("limit","existing","reserve")) and type(pairs) is int,"quota_integer")
  limit,existing,reserve=(receipt[k] for k in ("limit","existing","reserve"))
  need(0<limit<=100 and 0<=existing<=limit and 2<=reserve<=limit and 0<pairs<=50,"quota_bounds")
  t=datetime_of(receipt["observed"]);need(now()-dt.timedelta(hours=24)<=t<=now()+dt.timedelta(minutes=1),"bucket_receipt_stale")
  fp=digest(receipt)
  self.db.execute("BEGIN IMMEDIATE")
  try:
   old=self.db.execute("SELECT receipt,pairs,request FROM bucket_plans WHERE id=?",(request,)).fetchone()
   if old:
    need(old==(fp,pairs,receipt["account"]),"quota_idempotency")
   else:
    # Different receipts require offline reconciliation of prior plans before
    # admitting new capacity; refuse optimistic reset.
    need(not self.db.execute("SELECT 1 FROM bucket_plans WHERE request=? AND receipt<>?",(receipt["account"],fp)).fetchone(),"quota_reconciliation_required")
    used=self.db.execute("SELECT COALESCE(SUM(pairs),0) FROM bucket_plans WHERE request=?",(receipt["account"],)).fetchone()[0]
    need(existing+reserve+2*(used+pairs)<=limit,"bucket_quota_exhausted")
    self.db.execute("INSERT INTO bucket_plans VALUES(?,?,?,?)",(request,fp,pairs,receipt["account"]))
   self.db.commit()
  except Exception:self.db.rollback();raise
  return True
