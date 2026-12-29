"""Lab candidate: explicit bounded readback memory and cgroup admission.
No live endpoint, credentials or runtime deployment. Existing v2 auth scope stays
unchanged. Enable guard only in the explicitly reviewed candidate fixture.
"""
import ctypes,gc,os,threading,time
from contextlib import contextmanager
from pathlib import Path
MIB=1024*1024
READBACK_BUDGET=32*MIB
HEADROOM=48*MIB
_CGROUP=Path("/sys/fs/cgroup")
_lock=threading.Condition()
_inflight=0

def enabled():return os.getenv("HOSTEI_MEMORY_GUARD")=="true"

@contextmanager
def readback_reservation(n):
    # The current dual-lane window explicitly defers >30 MiB MIME; no
    # memory oversubscription or silently expanding the legacy solo limit.
    global _inflight
    if not enabled():
        yield;return
    if type(n)!=int or not 0<n<=READBACK_BUDGET:raise ValueError("readback memory bound")
    deadline=time.monotonic()+90
    with _lock:
        while _inflight+n>READBACK_BUDGET:
            remaining=deadline-time.monotonic()
            if remaining<=0:raise ValueError("readback reservation timeout")
            _lock.wait(remaining)
        _inflight+=n
    try:yield
    finally:
        with _lock:
            _inflight-=n
            _lock.notify_all()

def cgroup_stats():
    # Container cgroup v2, no host-wide process inspection.
    current=int((_CGROUP/"memory.current").read_text().strip())
    limit=int((_CGROUP/"memory.max").read_text().strip())
    events={k:int(v) for k,v in (line.split() for line in (_CGROUP/"memory.events").read_text().splitlines())}
    if limit!=256*MIB or current<0 or current>limit:raise ValueError("unexpected memory guard")
    return current,limit,events

def admit_envelope(n):
    if not enabled():return
    if type(n)!=int or n<=0:raise ValueError("invalid memory reservation")
    current,limit,events=cgroup_stats()
    # Reject before parsing/body APPEND; source reservations remain pending
    # until independent verification, never infer absence or retry blindly.
    if events.get("oom",0) or events.get("oom_kill",0):raise ValueError("prior gateway OOM")
    if current+n+HEADROOM>limit:raise ValueError("gateway memory backpressure")

def release_allocator():
    if not enabled():return
    # Only after receive() returned/failed and envelope-local payload and
    # sessions have been released. glibc malloc_trim is thread safe.
    gc.collect()
    libc=ctypes.CDLL(None)
    trim=libc.malloc_trim
    trim.argtypes=[ctypes.c_size_t];trim.restype=ctypes.c_int
    trim(0)
