"""Generic raw-mail ciphertext transport candidate. Not a production runner.
No customer identifiers, live endpoints or credentials in this module.
The caller must enforce immutable per-shard intent, global disk/budget journal,
exclusive lease, independent reader process and source health.
"""
import base64
import hashlib
import json
import os
import re
import stat
import time
import urllib.error
import urllib.parse
import urllib.request

CHUNK = 1024 * 1024
MAX_SHARD = 256 * CHUNK + 65536
MIN_LOCK_MS = 30 * 86400 * 1000
HEX = re.compile(r"^[0-9a-f]{64}$")
HEX1 = re.compile(r"^[0-9a-f]{40}$")
VERSION = re.compile(r"^[A-Za-z0-9_-]{1,300}$")
PREFIX = re.compile(r"^raw/[a-f0-9]{32}/[a-f0-9]{32}/$")


class Hold(Exception):
    """Fixed, non-sensitive category."""


def require(condition, category):
    if not condition:
        raise Hold(category)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise Hold("redirect_denied")


def official(url, kind):
    u = urllib.parse.urlsplit(url)
    require(u.scheme == "https" and not u.username and not u.password and
            u.port in (None, 443) and not u.fragment, "invalid_url")
    hosts = {
        "api": r"api[0-9]+\.backblazeb2\.com",
        "download": r"f[0-9]+\.backblazeb2\.com",
        "upload": r"pod-[a-z0-9-]+\.(?:backblazeb2\.com|backblaze\.com)",
    }
    require(kind in hosts and re.fullmatch(hosts[kind], u.hostname or ""),
            "invalid_host")
    if kind != "upload":
        require(u.path in ("", "/") and not u.query, "invalid_base")
        return url.rstrip("/")
    require(u.path.startswith("/b2api/") and not u.query, "invalid_upload_path")
    return url


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii")


def stat_tuple(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


class Deadline:
    def __init__(self, seconds, utc_expiry, rate=4 * CHUNK, calls=8):
        require(type(seconds) is int and 1 <= seconds <= 600, "window")
        require(type(utc_expiry) is int and utc_expiry > time.time(),
                "expiry")
        require(1 <= rate <= 4 * CHUNK and 1 <= calls <= 8, "pacing")
        self.stop = time.monotonic() + seconds
        self.expiry = utc_expiry
        self.rate = rate
        self.interval = 1.0 / calls
        self.next = time.monotonic()

    def check(self):
        left = min(self.stop - time.monotonic(), self.expiry - time.time())
        require(left > 0, "deadline")
        return min(15, max(0.1, left))

    def pace(self, n=0):
        self.check()
        finish = max(time.monotonic(), self.next) + max(self.interval if n == 0 else 0, n / self.rate)
        delay = finish - time.monotonic()
        require(finish < self.stop and time.time() + delay < self.expiry,
                "pacing_deadline")
        if delay > 0:
            time.sleep(delay)
        self.next = finish
        self.check()


class PacedBody:
    def __init__(self, fp, gate, expected):
        self.fp = fp
        self.gate = gate
        self.expected = expected
        self.count = 0
        self.sha = hashlib.sha256()
        self.sha1 = hashlib.sha1()

    def read(self, size=CHUNK):
        self.gate.check()
        require(type(size) is int and size >= 0, "body_read")
        data = self.fp.read(min(size, CHUNK))
        if data:
            self.count += len(data)
            require(self.count <= self.expected, "body_grew")
            self.gate.pace(len(data))
            self.sha.update(data)
            self.sha1.update(data)
        else:
            require(self.count == self.expected, "body_truncated")
        return data


def hash_file(fp, gate):
    sha = hashlib.sha256()
    sha1 = hashlib.sha1()
    n = 0
    while True:
        gate.check()
        b = fp.read(CHUNK)
        if not b:
            break
        n += len(b)
        require(n <= MAX_SHARD, "shard_size")
        sha.update(b)
        sha1.update(b)
    return n, sha.hexdigest(), sha1.hexdigest()


class Scope:
    def __init__(self, bucket, bucket_id, prefix, expires, retention_ms):
        require(re.fullmatch(r"[a-z0-9-]{6,63}", bucket) is not None and
                re.fullmatch(r"[a-f0-9]{24}", bucket_id) is not None and
                PREFIX.fullmatch(prefix), "scope")
        require(type(expires) is int and time.time() < expires <= time.time() + 172800,
                "scope_expiry")
        require(type(retention_ms) is int and retention_ms >= expires * 1000 + MIN_LOCK_MS,
                "retention_minimum")
        self.bucket, self.bucket_id, self.prefix = bucket, bucket_id, prefix
        self.expires, self.retention_ms = expires, retention_ms

    def object_key(self, digest):
        require(isinstance(digest, str) and HEX.fullmatch(digest), "digest")
        return self.prefix + "shards/" + digest + ".bin"

    def receipt(self, r):
        require(set(r) == {"key", "sha256", "sha1", "bytes"} and
                r["key"] == self.object_key(r["sha256"]) and
                HEX1.fullmatch(r["sha1"]) and type(r["bytes"]) is int and
                0 < r["bytes"] <= MAX_SHARD, "receipt")
        return r


class B2:
    """One role per process. Caller supplies trusted pipe-fd credentials only.
    This is not a CLI and cannot start a job by itself.
    """
    def __init__(self, creds, role, scope, gate, opener=None):
        require(role in ("writer", "reader"), "role")
        self.role, self.scope, self.gate = role, scope, gate
        self.opener = opener or urllib.request.build_opener(NoRedirect(), urllib.request.ProxyHandler({}))
        require(set(creds) == {"key_id", "application_key", "expirationTimestamp"}
                and all(isinstance(creds[k], str) and 1 <= len(creds[k]) <= 1000 for k in ("key_id", "application_key"))
                and type(creds["expirationTimestamp"]) is int, "credential_schema")
        auth = base64.b64encode((creds["key_id"] + ":" + creds["application_key"]).encode("ascii")).decode("ascii")
        a = self._json("https://api.backblazeb2.com/b2api/v4/b2_authorize_account", None, {"Authorization": "Basic " + auth})
        x = a.get("apiInfo", {}).get("storageApi", {})
        allowed = x.get("allowed", {})
        cap = {"listFiles", "writeFiles"} if role == "writer" else {"listFiles", "readFiles", "readFileRetentions"}
        require(set(allowed.get("capabilities", [])) == cap, "capabilities")
        require(allowed.get("buckets") == [{"id": scope.bucket_id, "name": scope.bucket}]
                and allowed.get("namePrefix") == scope.prefix, "bucket_prefix")
        exp = a.get("applicationKeyExpirationTimestamp")
        require(type(exp) is int and exp == creds["expirationTimestamp"] and
                time.time() * 1000 < scope.expires * 1000 <= exp, "key_expiry")
        self.api = official(x["apiUrl"], "api")
        self.download = official(x["downloadUrl"], "download")
        self.auth = a["authorizationToken"]
        require(isinstance(self.auth, str) and self.auth, "auth_token")
        self.upload = None

    def _open(self, url, data, headers, method=None):
        self.gate.pace()
        try:
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            return self.opener.open(req, timeout=self.gate.check())
        except Hold:
            raise
        except urllib.error.HTTPError as err:
            # No retry, even after transport or server error.
            raise Hold("http_" + str(err.code) if 400 <= err.code <= 599 else "http_other")
        except (OSError, urllib.error.URLError, ValueError):
            raise Hold("transport")

    def _json(self, url, payload, headers):
        h = dict(headers)
        body = None if payload is None else canonical(payload)
        if body is not None:
            h["Content-Type"] = "application/json"
        with self._open(url, body, h) as r:
            self.gate.check()
            data = r.read(4 * CHUNK + 1)
            require(len(data) <= 4 * CHUNK, "json_cap")
        try:
            return json.loads(data.decode("utf8"))
        except Exception:
            raise Hold("json")

    def _api(self, operation, payload):
        require(operation in ("b2_get_upload_url", "b2_list_file_versions"),
                "operation")
        return self._json(self.api + "/b2api/v4/" + operation, payload,
                          {"Authorization": self.auth})

    def versions(self, prefix, cap=10000):
        require(prefix == self.scope.prefix or
                (prefix.startswith(self.scope.prefix + "shards/") and
                 re.fullmatch(r"[0-9a-f]{64}\.bin", prefix[len(self.scope.prefix + "shards/"): ])),
                "list_prefix")
        require(type(cap) is int and 1 <= cap <= 10000, "inventory_cap")
        body = {"bucketId": self.scope.bucket_id, "prefix": prefix, "maxFileCount": 1000}
        cursors = set()
        rows = []
        while True:
            data = self._api("b2_list_file_versions", body)
            require(isinstance(data.get("files"), list), "list_format")
            for row in data["files"]:
                require(row.get("bucketId") == self.scope.bucket_id and
                        isinstance(row.get("fileName"), str) and
                        row["fileName"].startswith(prefix), "list_scope")
                rows.append(row)
                require(len(rows) <= cap, "inventory_cap")
            n, i = data.get("nextFileName"), data.get("nextFileId")
            if n is None:
                require(i is None, "cursor")
                return rows
            require(isinstance(n, str) and n.startswith(prefix) and
                    isinstance(i, str) and (n, i) not in cursors and len(cursors) < 15,
                    "cursor")
            cursors.add((n, i))
            body.update(startFileName=n, startFileId=i)

    def _match(self, row, receipt, retention=False):
        r = self.scope.receipt(receipt)
        require(row.get("bucketId") == self.scope.bucket_id and
                row.get("fileName") == r["key"] and row.get("action") == "upload" and
                row.get("contentLength") == r["bytes"] and row.get("contentSha1") == r["sha1"] and
                row.get("serverSideEncryption", {}).get("mode") == "SSE-B2" and
                isinstance(row.get("fileId"), str) and VERSION.fullmatch(row["fileId"]),
                "version_metadata")
        if retention:
            lock = row.get("fileRetention", {})
            value = lock.get("value") or {}
            require(lock.get("isClientAuthorizedToRead") is True and value.get("mode") == "compliance" and
                    type(value.get("retainUntilTimestamp")) is int and
                    value["retainUntilTimestamp"] >= self.scope.retention_ms,
                    "retention")
        return row["fileId"]

    def upload_once(self, receipt, fp):
        """Only ciphertext fp from caller's fsynced private spool. Caller must
        durably record sent intention before invoking and never retry ambiguity.
        """
        require(self.role == "writer", "writer_role")
        r = self.scope.receipt(receipt)
        require(not self.versions(r["key"], cap=2), "object_already_exists")
        st = os.fstat(fp.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and
                stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1 and
                st.st_size == r["bytes"] and fp.tell() == 0, "ciphertext_file")
        require(hash_file(fp, self.gate) == (r["bytes"], r["sha256"], r["sha1"]) and
                stat_tuple(st) == stat_tuple(os.fstat(fp.fileno())), "ciphertext_changed")
        fp.seek(0)
        if self.upload is None:
            u = self._api("b2_get_upload_url", {"bucketId": self.scope.bucket_id})
            require(u.get("bucketId") == self.scope.bucket_id, "upload_bucket")
            self.upload = (official(u["uploadUrl"], "upload"), u["authorizationToken"])
        url, tok = self.upload
        h = {"Authorization": tok, "X-Bz-File-Name": urllib.parse.quote(r["key"], safe="/"),
             "X-Bz-Content-Sha1": r["sha1"], "Content-Length": str(r["bytes"]),
             "Content-Type": "application/octet-stream", "X-Bz-Server-Side-Encryption": "AES256"}
        # No retention override capability; dedicated bucket default COMPLIANCE required.
        body = PacedBody(fp, self.gate, r["bytes"])
        with self._open(url, body, h, method="POST") as resp:
            self.gate.check()
            raw = resp.read(CHUNK + 1)
        require(len(raw) <= CHUNK and body.count == r["bytes"] and
                body.sha.hexdigest() == r["sha256"] and body.sha1.hexdigest() == r["sha1"] and
                stat_tuple(st) == stat_tuple(os.fstat(fp.fileno())), "upload_ambiguous")
        try:
            ack = json.loads(raw.decode("utf8"))
        except Exception:
            raise Hold("upload_ambiguous")
        return self._match(ack, r)

    def prove(self, receipt, ack_version=None, restore_sink=None):
        """Reader-only, exactly one version. No upload or repair operation.
        Return metadata proof only after full streamed independent SHA check.
        """
        require(self.role == "reader", "reader_role")
        r = self.scope.receipt(receipt)
        if restore_sink is not None:
            st=os.fstat(restore_sink.fileno())
            require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1 and st.st_size==0 and restore_sink.tell()==0,'restore_sink')
        rows = self.versions(r["key"], cap=2)
        require(len(rows) == 1, "missing_or_ambiguous")
        version = self._match(rows[0], r, retention=True)
        require(ack_version is None or ack_version == version, "ack_version")
        url = self.download + "/b2api/v4/b2_download_file_by_id?" + urllib.parse.urlencode({"fileId": version})
        sha = hashlib.sha256()
        sha1 = hashlib.sha1()
        n = 0
        with self._open(url, None, {"Authorization": self.auth}, method="GET") as resp:
            h = dict((k.lower(), v) for k, v in resp.headers.items())
            require(h.get("x-bz-file-id") == version and urllib.parse.unquote(h.get("x-bz-file-name", "")) == r["key"]
                    and h.get("x-bz-content-sha1") == r["sha1"] and
                    h.get("x-bz-file-retention-mode") == "compliance" and
                    int(h.get("x-bz-file-retention-retain-until-timestamp", "0")) >= self.scope.retention_ms,
                    "readback_headers")
            while True:
                self.gate.check()
                b = resp.read(CHUNK)
                if not b:
                    break
                n += len(b)
                require(n <= r["bytes"], "readback_size")
                self.gate.pace(len(b))
                sha.update(b)
                sha1.update(b)
                if restore_sink is not None: require(restore_sink.write(b)==len(b),'restore_sink_write')
        require((n, sha.hexdigest(), sha1.hexdigest()) == (r["bytes"], r["sha256"], r["sha1"]),
                "readback_hash")
        final = self.versions(r["key"], cap=2)
        require(len(final) == 1 and self._match(final[0], r, retention=True) == version,
                "version_changed")
        if restore_sink is not None:
            restore_sink.flush();os.fsync(restore_sink.fileno())
            require(os.fstat(restore_sink.fileno()).st_size==r["bytes"],"restore_sink_size")
        return dict(r, version_id=version, retention_ms=final[0]["fileRetention"]["value"]["retainUntilTimestamp"])
