"""Synthetic-only admission contract. No provider APIs, credentials, deployment,
or transport. Host monitor writes a root-owned aggregate file atomically. Gateway
reads via a read-only mount. Runtime integration and stress qualification remain
mandatory; do not deploy this standalone contract.
"""
import json
import os
from pathlib import Path
import re
import stat
import threading
import time
import uuid

MAX_RECORDS_PER_ENVELOPE = 128
MAX_BETWEEN_DRAINED_SCANS = 512
MAX_INFLIGHT = 2
SCHEMA1_OPERATIONAL_CEILING = 9000
MAX_SCAN_AGE_NS = 15_000_000_000
_FIELDS = {"windowId", "deadlineNs", "sequence", "startedNs", "finishedNs",
           "versions", "deleteMarkers", "latest", "ok"}

class WindowStopped(RuntimeError):
    """Sticky stop: no further admission, existing traffic may drain."""

class ScanRequired(RuntimeError):
    """Transient capacity hold: do not send; wait for a post-drain fresh scan."""

def _require(condition):
    if not condition:
        raise ValueError("storage gate rejected")

def _uint(x):
    return type(x) is int and x >= 0

def _identity(window_id):
    return isinstance(window_id, str) and re.fullmatch(r"[A-Za-z0-9_-]{16,128}", window_id) is not None

def _status_shape(o):
    _require(type(o) is dict and set(o) == _FIELDS)
    _require(_identity(o["windowId"]) and type(o["ok"]) is bool)
    _require(all(_uint(o[k]) for k in _FIELDS - {"windowId", "ok"}))
    _require(o["sequence"] > 0 and o["startedNs"] <= o["finishedNs"] < o["deadlineNs"])
    _require(o["latest"] <= o["versions"])
    return o

def _private_directory(path, owner_uid):
    p = Path(path)
    _require(p.is_absolute() and p.resolve() == p)
    fd = os.open(p, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        s = os.fstat(fd)
        _require(stat.S_ISDIR(s.st_mode) and s.st_uid == owner_uid and not s.st_mode & 0o022)
        return fd
    except BaseException:
        os.close(fd)
        raise

def _unique_pairs(pairs):
    out = {}
    for k, v in pairs:
        _require(k not in out)
        out[k] = v
    return out

def read_status(directory, owner_uid=0):
    """Read only aggregate file, never follow links, accept no secrets or extra fields."""
    d = _private_directory(directory, owner_uid)
    try:
        f = os.open("status.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=d)
        try:
            s = os.fstat(f)
            _require(stat.S_ISREG(s.st_mode) and s.st_uid == owner_uid and
                     s.st_nlink == 1 and not s.st_mode & 0o022 and 0 < s.st_size <= 4096)
            data = os.read(f, 4097)
            t = os.fstat(f)
            _require(len(data) == s.st_size and
                     (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns) ==
                     (t.st_dev, t.st_ino, t.st_size, t.st_mtime_ns))
            return _status_shape(json.loads(data, object_pairs_hook=_unique_pairs))
        finally:
            os.close(f)
    finally:
        os.close(d)

def publish_status(directory, status, owner_uid=0):
    """Fixture writer for validated aggregate. Real monitor must be separately
    qualified, exclusively root-operated, no automatic retry/restart."""
    _require(os.geteuid() == owner_uid)
    payload = json.dumps(_status_shape(status), sort_keys=True, separators=(",", ":")).encode()
    _require(len(payload) <= 4096)
    d = _private_directory(directory, owner_uid)
    name = ".status-" + uuid.uuid4().hex
    try:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o444, dir_fd=d)
        try:
            n = 0
            while n < len(payload):
                written = os.write(fd, payload[n:])
                _require(written > 0)
                n += written
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(name, "status.json", src_dir_fd=d, dst_dir_fd=d)
        os.fsync(d)
    finally:
        try:
            os.unlink(name, dir_fd=d)
        except FileNotFoundError:
            pass
        os.close(d)

class StorageAdmission:
    """Process-local synchronized reservation accounting. Use only with V4's
    separately persisted O_EXCL launch marker and independent revocation timer;
    no restart or resume of this in-memory state in the same window."""
    def __init__(self, directory, window_id, deadline_ns, baseline_total, max_records,
                 *, owner_uid=0, clock=time.time_ns):
        _require(_identity(window_id) and _uint(deadline_ns) and _uint(baseline_total))
        _require(type(max_records) is int and 0 < max_records <= 10_000)
        _require(baseline_total + max_records <= SCHEMA1_OPERATIONAL_CEILING)
        _require(clock() < deadline_ns)
        self.directory = directory
        self.owner_uid = owner_uid
        self.window_id = window_id
        self.deadline_ns = deadline_ns
        self.baseline_total = baseline_total
        self.max_records = max_records
        self.clock = clock
        self.lock = threading.Lock()
        self.stopped = False
        self.reason = None
        self.previous = None
        self.confirmed_admitted = 0
        self.admitted = 0
        self.inflight = {}
        self.last_release_ns = None
        self.last_clock_ns = None
        self.ticket_counter = 0

    def _stop(self, reason):
        self.stopped = True
        self.reason = self.reason or reason
        raise WindowStopped(self.reason)

    def _now(self):
        now = self.clock()
        if not _uint(now) or (self.last_clock_ns is not None and now < self.last_clock_ns):
            self._stop("clock_rollback")
        self.last_clock_ns = now
        return now

    def _check_locked(self):
        if self.stopped:
            raise WindowStopped(self.reason)
        try:
            now = self._now()
            o = read_status(self.directory, self.owner_uid)
            _require(o["ok"] is True and o["windowId"] == self.window_id and
                     o["deadlineNs"] == self.deadline_ns and now < self.deadline_ns)
            _require(o["startedNs"] <= o["finishedNs"] <= now and
                     now - o["startedNs"] <= MAX_SCAN_AGE_NS)
            total = o["versions"] + o["deleteMarkers"]
            _require(total < SCHEMA1_OPERATIONAL_CEILING)
            previous = self.previous
            if previous is None:
                _require(total == self.baseline_total)
            elif o["sequence"] == previous["sequence"]:
                _require(o == previous)
            else:
                _require(o["sequence"] > previous["sequence"] and
                         o["startedNs"] > previous["finishedNs"] and
                         o["versions"] >= previous["versions"] and
                         o["deleteMarkers"] >= previous["deleteMarkers"])
            # A scan which started while ANY earlier request may have been
            # in flight cannot replenish the 512-record budget. Even after the
            # request releases, require a strictly later scan start.
            if not self.inflight and self.last_release_ns is not None and o["startedNs"] > self.last_release_ns:
                self.confirmed_admitted = self.admitted
            self.previous = dict(o)
            # Reserve pessimistically all unverified admissions plus all future
            # eligible records. Not a proof one record => one physical version;
            # exact inventory cap and headroom remain separate operational gates.
            _require(total + (self.max_records - self.confirmed_admitted) <= SCHEMA1_OPERATIONAL_CEILING)
            return total
        except WindowStopped:
            raise
        except Exception:
            self._stop("invalid_or_stale_storage_status")

    def check(self):
        """Heartbeat/probe without admitting any message."""
        with self.lock:
            total = self._check_locked()
            return {"versionsAndMarkers": total, "admitted": self.admitted,
                    "sinceDrainedScan": self.admitted - self.confirmed_admitted,
                    "inflight": len(self.inflight), "stopped": False}

    def synthetic_snapshot(self):
        """Aggregate debug data for CI only; never identities or credentials."""
        with self.lock:
            now=self.clock();start=self.previous["startedNs"] if self.previous else None
            return {"admitted":self.admitted,"confirmed":self.confirmed_admitted,"inflight":len(self.inflight),
                    "sampleSequence":self.previous["sequence"] if self.previous else 0,
                    "sampleAgeMs":(now-start)//1_000_000 if start is not None else -1,
                    "lastReleaseAgeMs":(now-self.last_release_ns)//1_000_000 if self.last_release_ns is not None else -1,
                    "scanAfterRelease":start is not None and self.last_release_ns is not None and start>self.last_release_ns}

    def reserve(self, count):
        """Call only once actual manifest count is validated, BEFORE any APPEND."""
        with self.lock:
            self._check_locked()
            if type(count) is not int or not 1 <= count <= MAX_RECORDS_PER_ENVELOPE:
                self._stop("invalid_envelope_count")
            if self.admitted + count > self.max_records:
                self._stop("window_record_cap")
            if len(self.inflight) >= MAX_INFLIGHT:
                raise ScanRequired("inflight_cap")
            if self.admitted - self.confirmed_admitted + count > MAX_BETWEEN_DRAINED_SCANS:
                raise ScanRequired("post_drain_scan_required")
            self.ticket_counter += 1
            ticket = self.ticket_counter
            self.inflight[ticket] = count
            self.admitted += count
            return ticket

    def abort(self):
        """Latch stop when an external pre-APPEND bounded wait fails."""
        with self.lock:
            self._stop("pre_append_wait_failed")

    def release(self, ticket, *, success):
        """Never refunds admission even when APPEND fails or ACK is uncertain."""
        with self.lock:
            if type(ticket) is not int or ticket not in self.inflight or type(success) is not bool:
                self._stop("release_contract")
            del self.inflight[ticket]
            self.last_release_ns = self._now()
            if not success:
                self._stop("ambiguous_or_failed_request")
