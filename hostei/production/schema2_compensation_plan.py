"""Synthetic-only compensation window planner. No executor, network or secrets.
An estimate is NOT runtime approval, and never changes the recurring schedule.
"""
from datetime import datetime,timedelta,timezone
from schema2_capacity import estimate_first_full, GIB

CAP_SECONDS=600
LEAD_SECONDS=180
RETENTION_DAYS=30
MIN_FREE=20*GIB

def utc(t):
    if not isinstance(t,datetime) or t.tzinfo is None or t.utcoffset()!=timedelta(0):
        raise ValueError("explicit UTC datetime required")
    return t

def plan(entries,*,now,due,recurring_hour,recurring_minute,
         free_bytes,bytes_per_second,requests_per_second,
         max_extra_bytes,max_extra_usd,storage_usd_per_gb_month,
         egress_usd_per_gb,measured_lab=False):
    now,due=utc(now),utc(due)
    if not (type(recurring_hour) is int and type(recurring_minute) is int
            and 0<=recurring_hour<24 and 0<=recurring_minute<60):
        raise ValueError("recurring schedule")
    if max_extra_bytes<=0 or max_extra_usd<0 or egress_usd_per_gb<0:
        raise ValueError("budget explicit")
    start=due-timedelta(seconds=LEAD_SECONDS)
    end=start+timedelta(seconds=CAP_SECONDS)
    holds=[]
    if now>start or due<=now: holds.append("stale_or_late_window")
    # Check neighboring recurrence days, not merely today's timestamp.
    for day in (-1,0,1):
        r=(due+timedelta(days=day)).replace(hour=recurring_hour,minute=recurring_minute,
                                          second=0,microsecond=0)
        r_start=r-timedelta(seconds=LEAD_SECONDS)
        r_end=r_start+timedelta(seconds=CAP_SECONDS)
        if start<r_end and r_start<end: holds.append("overlap_recurring_window")
    # Reserve full lead: native capture timing is separate evidence, not
    # instantaneously assumed. No compensatory override of 600-second cap.
    p=estimate_first_full(entries,free_bytes=free_bytes,reserve_bytes=MIN_FREE,
                          bytes_per_second=bytes_per_second,requests_per_second=requests_per_second,
                          timeout_seconds=CAP_SECONDS-LEAD_SECONDS,
                          storage_usd_per_gb_month=storage_usd_per_gb_month)
    holds.extend(p["issues"])
    # Worst-case egress charged: provider free allowance not assumed.
    # All transfer bytes conservatively priced as egress, even PUT traffic.
    cost=p["logical_bytes"]/1e9*float(storage_usd_per_gb_month)+p["transfer_bytes_estimate"]/1e9*egress_usd_per_gb
    if p["logical_bytes"]+p["manifest_bytes_upper"]*2>max_extra_bytes:
        holds.append("extra_storage_cap")
    if cost>max_extra_usd: holds.append("extra_cost_cap")
    if not measured_lab: holds.append("measured_lab_capacity_missing")
    return {"mode":"SYNTHETIC_PLAN_NO_EXECUTION","state":"HOLD" if holds else "SYNTHETIC_FITS_NOT_AUTHORIZED",
            "holds":sorted(set(holds)),"start_utc":start.isoformat(),"due_utc":due.isoformat(),
            "hard_end_utc":end.isoformat(),"retention_days":RETENTION_DAYS,
            "cap_seconds":CAP_SECONDS,"available_copy_seconds":CAP_SECONDS-LEAD_SECONDS,
            "plan":p,"worst_case_extra_usd":round(cost,6),
            "production_gates":["native task exact one-shot permission not persisted",
              "quiet capture and version retention from frozen source until proof",
              "independent scoped readback and signed closure; no marker on failure",
              "no conflicting migration or scheduled backup; no schedule mutation",
              "current deployed image provenance and explicit operator approval"]}
