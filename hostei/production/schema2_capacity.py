"""Streaming dry-run plan only; no data transfer, REST/PUT or rate claims.
Cost coefficients are explicit user/provider inputs, never assumed tariffs."""
from decimal import Decimal
import math
from backup_schema2_prototype import (
    MAX_PART,MAX_PARTS,MAX_RECORDS,MAX_LINE,MAX_SHARD,MAX_SHARDS,MAX_ROOT,
    canon,validate_item,need
)

GB=10**9
GIB=1024**3

def estimate_first_full(entries,*,part_size=MAX_PART,shard_limit=MAX_SHARD,
                        free_bytes,reserve_bytes=20*GIB,bytes_per_second,
                        requests_per_second,timeout_seconds,
                        storage_usd_per_gb_month=None,blended_request_usd_per_1000=None):
    """Size/identity descriptors only. Upper metadata bound is conservative,
    not exact provider bill; actual throughput and file overhead must be sampled.
    Requests include source GET, write PUT, proof HEAD, independent HEAD+GET,
    plus worst one additional retention GET per proof and three LIST scans.
    """
    need(1024<=part_size<=MAX_PART and 1024<=shard_limit<=MAX_SHARD,"capacity_limits")
    need(type(free_bytes) is int and type(reserve_bytes) is int and reserve_bytes>=20*GIB,
         "capacity_minimum_reserve")
    need(bytes_per_second>0 and requests_per_second>0 and timeout_seconds>0,"capacity_throughput_required")
    counts={};total=blob_bytes=parts=records=manifest_bound=in_shard=shards=0
    issues=[]
    largest=0
    for spec in entries:
        item=spec.document();validate_item(item)
        size=item["size"];largest=max(largest,size)
        total+=size;records+=1
        k=item["kind"];counts[k]=counts.get(k,0)+1
        if k=="blob":blob_bytes+=size
        chunks=(size+part_size-1)//part_size
        parts+=chunks
        if chunks>MAX_PARTS and "part_count_limit" not in issues:issues.append("part_count_limit")
        # Conservative encoded reference bound (key path, exact version,
        # hash/size, mode/date, JSON escaping). Actual manifest tighter.
        bound=len(canon(item))+256+chunks*1050
        manifest_bound+=bound
        if bound>min(MAX_LINE,shard_limit) and "line_limit" not in issues:issues.append("line_limit")
        if in_shard and in_shard+bound>shard_limit:shards+=1;in_shard=0
        in_shard+=bound
    if in_shard:shards+=1
    if records>MAX_RECORDS:issues.append("record_limit")
    if shards>MAX_SHARDS or shards*1200+4096>MAX_ROOT:issues.append("root_marker_bound")
    if not records:issues.append("empty_inventory")
    for k in ("native_manifest","backup_key","blob_key","config_capsule"):
        if counts.get(k)!=1:issues.append("required_native_metadata")
    if counts.get("native_chunk",0)<1:issues.append("native_chunk_missing")
    # Bound for scratch journal/index metadata; not payload staging.
    # Reserve margin and 3 max part buffers/scratch. Full disaster restore
    # to local disk is NOT represented; restore streams to separate target.
    scratch_estimate=256*1024**2+3*part_size+2*manifest_bound+records*8192+parts*2048
    if free_bytes<reserve_bytes+scratch_estimate:issues.append("scratch_reserve")
    blobs=counts.get("blob",0)
    object_puts=parts+shards+1
    lists=3*((blobs+999)//1000) # minimum stable lists; authoritative guard may need more
    requests=blobs+object_puts*6+lists
    bytes_estimate=blob_bytes+2*total+2*manifest_bound
    elapsed_lower=max(bytes_estimate/bytes_per_second,requests/requests_per_second)
    elapsed_serial=bytes_estimate/bytes_per_second+requests/requests_per_second
    if elapsed_serial>timeout_seconds:issues.append("time_window_estimate")
    costs={}
    if storage_usd_per_gb_month is not None:
        unit=Decimal(str(storage_usd_per_gb_month));need(unit>=0,"price_input")
        costs["one_full_payload_usd_per_month"]=str((Decimal(total)/GB*unit).quantize(Decimal("0.01")))
        costs["thirty_full_payload_usd_per_month"]=str((Decimal(30*total)/GB*unit).quantize(Decimal("0.01")))
    if blended_request_usd_per_1000 is not None:
        unit=Decimal(str(blended_request_usd_per_1000));need(unit>=0,"price_input")
        costs["synthetic_blended_request_usd"]=str((Decimal(requests)/1000*unit).quantize(Decimal("0.01")))
    return dict(mode="DRY_RUN_ESTIMATE_NO_WRITE",records=records,counts=counts,
                logical_bytes=total,blob_bytes=blob_bytes,largest=largest,parts=parts,
                shard_count_upper=shards,manifest_bytes_upper=manifest_bound,
                root_bytes_upper=shards*1200+4096,scratch_bytes_estimate=scratch_estimate,
                disk_reserve_bytes=reserve_bytes,first_full_stored_payload_bytes=total,
                thirty_full_stored_payload_bytes=total*30,request_estimate=requests,
                transfer_bytes_estimate=bytes_estimate,elapsed_lower_seconds=math.ceil(elapsed_lower),
                elapsed_serial_seconds=math.ceil(elapsed_serial),timeout_seconds=timeout_seconds,
                eligible_for_benchmark=not issues,issues=issues,illustrative_costs=costs)

def aggregate_sensitivity(*,assumed_blob_count,assumed_total_blob_bytes,part_size=MAX_PART,
                          changed_bytes_per_day=None,retention_days=30):
    """For an aggregate where messages != actual blobs, label as assumption.
    This is never a deploy gate or a proof of expected real savings."""
    need(type(assumed_blob_count) is int and assumed_blob_count>0 and
         type(assumed_total_blob_bytes) is int and assumed_total_blob_bytes>0 and
         type(retention_days) is int and retention_days>=30 and 1024<=part_size<=MAX_PART,
         "aggregate_assumption")
    upper_parts=assumed_blob_count+assumed_total_blob_bytes//part_size
    if changed_bytes_per_day is not None:
        need(type(changed_bytes_per_day) is int and 0<=changed_bytes_per_day<=assumed_total_blob_bytes,
             "delta_assumption")
    return dict(mode="ILLUSTRATIVE_ASSUMPTION_NOT_READINESS",
                assumed_blob_count=assumed_blob_count,
                assumed_total_blob_bytes=assumed_total_blob_bytes,
                possible_parts_upper=upper_parts,
                full_retained_payload_bytes=assumed_total_blob_bytes*retention_days,
                ideal_verified_dedup_retained_payload_bytes=(
                    assumed_total_blob_bytes+(retention_days-1)*changed_bytes_per_day
                    if changed_bytes_per_day is not None else None),
                note="Ideal reuse requires authenticated exact-version and proven lock extension; otherwise copies recur.")
