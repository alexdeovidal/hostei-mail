"""Strict two-lane migration scheduler (no network, source or credential access).
A reviewed adapter supplies each lane; no live execution is permitted by CI.
All reservations are in bytes/messages before sending either account.
"""
import time
from concurrent.futures import ThreadPoolExecutor
from source_stream_contract import require
MIB=1024*1024
POLICY={"max_messages":10000,"max_bytes":4*1024*MIB,"work_seconds":45*60,"drain_seconds":15*60,"ttl_seconds":90*60,"send_margin":240,"pilot_count":32,"pilot_bytes":16*MIB,"regular_count":64,"regular_bytes":30*MIB,"ramp_count":128}

def validate_policy(policy):
    require(set(policy)==set(POLICY),"policy shape")
    require(all(type(v)==int and 0<v<=POLICY[k] for k,v in policy.items()),"policy upper bound")
    require(policy["work_seconds"]+policy["drain_seconds"]<policy["ttl_seconds"] and policy["send_margin"]<policy["work_seconds"],"deadline order")
    require(policy["pilot_count"]<=policy["regular_count"]<=policy["ramp_count"] and policy["pilot_bytes"]<=policy["regular_bytes"],"ramp bounds")
    require(2*policy["regular_bytes"]+2*256*1024+8<=64*MIB+256*1024+4,"aggregate envelope budget")

def bounded_plan(source,j,account,boxes,custom,cursor,max_count,max_bytes):
    """Return only a contiguous allowed set of new rows. Never reserve > lane cap.
    Large but supported MIME (30–50MB) is explicitly deferred to solo lane.
    50MB+ needs a separately reviewed import; do not truncate.
    """
    from indexed_jmap_runner import keywords
    from envelope_sender import MAX_MIME
    require(1<=max_count<=128 and 0<max_bytes<=30*MIB,"lane cap")
    require(not j.execute("SELECT 1 FROM receipts WHERE account=? AND state<>'verified' LIMIT 1",(account,)).fetchone(),"unreconciled prior receipt")
    chosen=[];used=0;last=cursor;deferred={"oversize":0,"solo":0,"empty":0,"deleted_or_passed":0,"verified":0,"budget_wait":0}
    rows=source.db.execute("SELECT rowid FROM source_index WHERE rowid>? AND substr(relative_path,1,?)=? ORDER BY rowid LIMIT 2048",(cursor,len(account)+1,account+"/")).fetchall()
    for rid, in rows:
        r=source.row(rid);path,folder,k,size=r[0],r[1],r[2],r[4]
        prior=j.execute("SELECT state FROM receipts WHERE account=? AND logical_folder=? AND source_key=?",(account,folder,k)).fetchone()
        if prior:
            require(prior[0]=="verified","pending")
            deferred["verified"]+=1;last=rid;continue
        if size>MAX_MIME:deferred["oversize"]+=1;last=rid;continue
        if size==0:deferred["empty"]+=1;last=rid;continue
        flags=path.split("/")[-1].partition(":2,")[2]
        if "T" in flags or "P" in flags:deferred["deleted_or_passed"]+=1;last=rid;continue
        require(folder in boxes,"missing folder");keywords(path.split("/")[-1],custom.get(folder,{}))
        if size>30*MIB:deferred["solo"]+=1;last=rid;continue
        if size>max_bytes or used+size>max_bytes or len(chosen)>=max_count:
            # A record exceeding a small pilot or remaining window budget is
            # NEVER skipped. Scheduler can advance to larger wave or stop.
            if not chosen:deferred["budget_wait"]+=1
            break
        chosen.append(rid);used+=size;last=rid
    return {"ids":chosen,"bytes":used,"next_cursor":last,"deferred":deferred,"end":not rows}

def run(factories,policy=POLICY,clock=time.monotonic,cleanup=None,stop_requested=lambda:False,checkpoint=lambda _:None):
    validate_policy(policy);require(len(factories)==2 and cleanup is not None,"exactly two lane factories and cleanup callback")
    start=clock();work_end=start+policy["work_seconds"];drain_end=work_end+policy["drain_seconds"]
    pools=[ThreadPoolExecutor(max_workers=1) for _ in factories]
    lanes=[];count=total=wave=0;counts=[0,0];bytes_by=[0,0];status="STOPPED";errors=0
    try:
        # Each lane owns its SQLite connections and locks on one dedicated thread.
        for p,f in zip(pools,factories):lanes.append(p.submit(f).result())
        ids=[p.submit(l.preflight).result() for p,l in zip(pools,lanes)]
        require(len(set(ids))==2,"same destination account twice")
        while clock()+policy["send_margin"]<work_end and count<policy["max_messages"] and total<policy["max_bytes"]:
            # Boundary only: all previous futures and count checks finished.
            if stop_requested():status="STOP_REQUESTED";break
            limit=policy["pilot_count"] if wave==0 else policy["regular_count"] if wave<3 else policy["ramp_count"]
            byte_limit=policy["pilot_bytes"] if wave==0 else policy["regular_bytes"]
            plans=[];reserved_count=reserved_bytes=0;progress=False
            # Plan sequentially to reserve exact overall window budget before
            # either write. No transfer happens during this phase.
            for k,(p,l) in enumerate(zip(pools,lanes)):
                left_count=min(limit,policy["max_messages"]-count-reserved_count)
                left_bytes=min(byte_limit,policy["max_bytes"]-total-reserved_bytes)
                if left_count<=0 or left_bytes<=0:continue
                plan=p.submit(l.plan,left_count,left_bytes).result()
                require(set(plan)=={"ids","bytes","next_cursor","deferred","end"},"plan contract")
                chosen=plan["ids"];n=len(chosen);b=plan["bytes"]
                require(type(chosen)==list and len(set(chosen))==n and all(type(x)==int and x>0 for x in chosen) and type(b)==int and ((n==0 and b==0) or (0<n<=left_count and 0<b<=left_bytes)),"invalid reservation")
                if n:
                    plans.append((k,plan));reserved_count+=n;reserved_bytes+=b
                else:
                    progress=p.submit(l.advance_empty,plan).result() or progress
            require(reserved_count+count<=policy["max_messages"] and reserved_bytes+total<=policy["max_bytes"] and reserved_bytes<=2*30*MIB,"global reservation cap")
            if wave==0 and len(plans)!=2:
                # Do not silently waive the two-account pilot or raise its byte
                # limit when the next candidate is too large. Keep all new
                # selected IDs unreserved. Operator chooses a different lane.
                if progress:continue
                status="PILOT_NO_TWO_CANDIDATES";break
            if not plans:
                if progress:continue
                status="INDEX_END_OR_BUDGET";break
            require(clock()+policy["send_margin"]<work_end,"deadline crossed during preflight")
            if stop_requested():status="STOP_REQUESTED";break
            pending=[(k,plan,pools[k].submit(lanes[k].send,plan)) for k,plan in plans]
            failure=False
            # Wait for both in-flight operations before another wave; a
            # failed lane never triggers a blind retry, even if sibling succeeds.
            for k,plan,f in pending:
                try:
                    n,b=f.result();require((n,b)==(len(plan["ids"]),plan["bytes"]),"receipt totals")
                    counts[k]+=n;bytes_by[k]+=b;count+=n;total+=b
                except BaseException:failure=True;errors+=1
            if failure:status="RECONCILE_PENDING";break
            for k,_,_ in pending:
                try:pools[k].submit(lanes[k].check_counts).result()
                except BaseException:failure=True;errors+=1
            if failure:status="RECONCILE_PENDING";break
            wave+=1
            checkpoint({"wave":wave,"verified":count,"bytes":total,"counts":list(counts),"bytes_by_lane":list(bytes_by)})
        else:status="WINDOW_LIMIT"
    except BaseException:
        status="RECONCILE_PENDING";errors+=1
    finally:
        # The operator's independent target rollback timer already exists before
        # any source transfer. A local deadline is not that timer. Cleanup must
        # report failure, never imply target revocation from process exit.
        for p,l in zip(pools,lanes):
            try:p.submit(l.reconcile_and_close,drain_end).result()
            except BaseException:errors+=1;status="RECONCILE_PENDING"
        for p in pools:p.shutdown(wait=True)
        transfer_status=status
        try:
            require(cleanup(drain_end),"cleanup not independently confirmed")
        except BaseException:errors+=1;status="CLEANUP_UNCONFIRMED"
    return {"status":status,"transferStatus":transfer_status,"verified":count,"bytes":total,"counts":counts,"bytes_by_lane":bytes_by,"waves":wave,"errors":errors}
