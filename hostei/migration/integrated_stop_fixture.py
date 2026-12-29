"""Real synthetic gateway integration for protected boundary stop.
No live config, source, server or credentials; invoked only by disposable CI.
Each lane contains 96 records. Exactly pilot 32 each may transfer, then the
atomic protected marker stops the scheduler at the completed wave boundary.
"""
import json,os,pathlib
from jmap_stream_ci import check
from throughput_fixture import FixtureLane
from dual_window_scheduler import run,POLICY
from request_window_stop import request_stop
from window_root_adapter import stop_marker

class StopLane(FixtureLane):
    def reconcile_and_close(self,deadline):
        self.check_counts()
        j=self.journal
        verified=j.execute("SELECT count(*),count(DISTINCT destination_id),sum(size) FROM receipts WHERE state='verified'").fetchone()
        check(verified[0]==verified[1]==32 and verified[2]>0,"stop exact receipts")
        check(j.execute("SELECT count(*) FROM uid_receipts_v2").fetchone()[0]==32,"typed stop ledger")
        check(not j.execute("SELECT 1 FROM receipts WHERE state!='verified'").fetchone(),"pending at boundary")
        check(self.source.db.execute("SELECT count(*) FROM source_index").fetchone()[0]==96,"source fixture unchanged")
        self.source.db.close();self.idx.close();j.close();self.closed=True

def exercise(p,alice,bob,c,cb,docker):
    check(os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("RUNNER_ENVIRONMENT")=="github-hosted","fixture only")
    p=p/"integrated-stop";p.mkdir(mode=0o700)
    maps=[];names=[]
    for name,admin in (("alice",alice),("bob",bob)):
        logical=name+"-stop";names.append(logical)
        parent=admin.mailbox("Boundary stop "+logical)
        child=admin.call("Mailbox/set",{"create":{"x":{"name":"Boundary nested","parentId":parent,"isSubscribed":True}}})["created"]["x"]["id"]
        maps.append({logical:parent,logical+"/.Nested":child})
    operator=p/"operator";operator.mkdir(mode=0o700)
    cfg={"windowId":"synthetic-exact-v3-stop","rollbackArmedEvidence":str(operator/"rollback.json")}
    config=operator/"config.json";config.write_text(json.dumps(cfg));config.chmod(0o600)
    lanes=[];called=[]
    def factory(account,client,boxes):
        lane=StopLane(p,account,client,boxes,96);lanes.append(lane);return lane
    def requested():
        if len(lanes)==2 and all(x.cursor>=32 for x in lanes) and not called:
            check(request_stop(str(config)),"atomic marker not written");called.append(True)
        return stop_marker(cfg)
    result=run([lambda:factory(names[0],c,maps[0]),lambda:factory(names[1],cb,maps[1])],policy=POLICY,stop_requested=requested,cleanup=lambda d:len(lanes)==2 and all(x.closed for x in lanes))
    check(result["status"]=="STOP_REQUESTED" and result["verified"]==64 and result["counts"]==[32,32] and result["waves"]==1 and result["errors"]==0 and len(called)==1,"protected boundary stop")
    for admin,boxes in ((alice,maps[0]),(bob,maps[1])):
        actual=sum(admin.call("Email/query",{"filter":{"inMailbox":box},"limit":1,"calculateTotal":True})["total"] for box in boxes.values())
        check(actual==32,"extra APPEND after marker")
    print("INTEGRATED_REAL_BOUNDARY_STOP",result["verified"],result["bytes"],"REMAINING_UNSENT",128,"WAVES",result["waves"],flush=True)
