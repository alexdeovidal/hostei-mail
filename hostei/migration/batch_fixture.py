"""Domain-scoped, offline migration adapter contract. No network, SQL or production executor.
The fixture adapter uses invented metadata only; never feed real password hashes to this CLI.
"""
import argparse
import collections
import hashlib
import json
import re
import sys

DOMAIN = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+\Z")
SHA512 = re.compile(r"\$6\$(?:rounds=[0-9]+\$)?[A-Za-z0-9./]{1,16}\$[A-Za-z0-9./]{86}\Z")
MD5 = re.compile(r"\$1\$[A-Za-z0-9./]{1,8}\$[A-Za-z0-9./]{22}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
IMAGE = "sha256:00e545de8dc8a518a3985a3f4b2217ebfef74e2778de5e6c0a29aadb44ea1aae"

class Rejected(Exception): pass

def check(condition, msg):
    if not condition: raise Rejected(msg)

def norm_hash(value):
    """Only in-memory synthetic classification; never include verifier in a plan/report."""
    if not isinstance(value, str): return None
    schemes = [("{SHA512-CRYPT}", SHA512, "sha512-crypt"), ("{MD5-CRYPT}", MD5, "md5-crypt")]
    for wrapper, pattern, label in schemes:
        raw = value[len(wrapper):] if value.startswith(wrapper) else value
        if pattern.fullmatch(raw): return label, raw
    return None

def scope(address, domain):
    check(isinstance(address, str) and address.count("@") == 1 and address == address.lower(), "invalid principal")
    local, suffix = address.split("@")
    check(bool(re.fullmatch(r"[a-z0-9_.+-]+", local)) and suffix == domain, "out-of-scope principal")

def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":")).encode()

def digest(x): return hashlib.sha256(canonical(x)).hexdigest()

def message(m):
    check(isinstance(m, dict) and set(m) == {"sha256", "date", "flags"}, "invalid message metadata")
    check(isinstance(m["sha256"], str) and SHA.fullmatch(m["sha256"]), "invalid digest")
    check(isinstance(m["date"], str) and bool(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", m["date"])), "invalid date")
    check(isinstance(m["flags"], list) and all(isinstance(f, str) for f in m["flags"]), "invalid flags")
    check("\\Deleted" not in m["flags"], "deleted messages require explicit resolution")
    # Source adapter must verify $hasattachment/$hasnoattachment against MIME before stripping
    check(not any(f.lower() in ("$hasattachment", "$hasnoattachment") for f in m["flags"]), "derived flags require verified normalization")
    return (m["sha256"], m["date"], tuple(sorted(set(m["flags"]) - {"\\Recent"})))

def folders(account):
    check(isinstance(account["folders"], dict), "invalid folders")
    for name, value in account["folders"].items():
        check(isinstance(name, str) and name and "\x00" not in name, "invalid folder")
        check(set(value) == {"subscribed", "messages"} and type(value["subscribed"]) == bool and isinstance(value["messages"], list), "invalid folder metadata")
        for m in value["messages"]: message(m)
    return account["folders"]

def inventory(src, domain):
    check(isinstance(domain, str) and DOMAIN.fullmatch(domain) and domain.endswith(".example"), "fixture domain required")
    check(src.get("synthetic") is True and src.get("domain") == domain, "source mismatch")
    check(set(src) == {"synthetic", "domain", "accounts", "aliases"}, "unsupported source schema")
    check(isinstance(src["accounts"], list) and isinstance(src["aliases"], list), "invalid inventory")
    accounts, counts = {}, collections.Counter()
    for a in src["accounts"]:
        check(set(a) == {"address", "verifier", "folders"}, "unsupported account metadata")
        scope(a["address"], domain)
        check(a["address"] not in accounts, "duplicate account")
        n = norm_hash(a["verifier"])
        counts[n[0] if n else "unsupported"] += 1
        folders(a)
        accounts[a["address"]] = a
    aliases = {}
    for a in src["aliases"]:
        check(set(a) == {"address", "target"}, "unsupported alias")
        scope(a["address"], domain); scope(a["target"], domain)
        check(a["target"] in accounts and a["address"] not in accounts and a["address"] not in aliases, "alias collision or invalid target")
        aliases[a["address"]] = a["target"]
    return accounts, aliases, counts

def prepare(job, src, dst):
    check(set(job) == {"domain", "destination", "image", "job_id"}, "invalid job")
    domain = job["domain"]
    check(job["image"] == IMAGE and job["destination"].startswith("fixture://") and re.fullmatch(r"[a-z0-9-]{8,64}", job["job_id"]), "destination pin failed")
    accounts, aliases, counts = inventory(src, domain)
    check(set(dst) == {"destination", "image", "job_id", "accounts", "aliases"} and all(dst[k] == job[k] for k in ("destination", "image", "job_id")), "destination mismatch")
    for a in dst["accounts"]: scope(a, domain)
    for a, target in dst["aliases"].items(): scope(a, domain); scope(target, domain)
    check(set(dst["accounts"]).issubset(accounts) and set(dst["aliases"]).issubset(aliases), "destination collision")
    check(all(aliases[a] == t for a,t in dst["aliases"].items()), "alias conflict")
    pending = sum(a not in dst["accounts"] for a in accounts)
    for addr, existing in dst["accounts"].items():
        check(set(existing) == {"job_id", "folders", "scheme"} and existing["job_id"] == job["job_id"], "foreign mailbox; no overwrite")
        n = norm_hash(accounts[addr]["verifier"])
        check(n is not None and existing["scheme"] == n[0], "auth scheme mismatch")
        folders(existing)
    summary = {"job_id":job["job_id"], "domain":domain, "destination":job["destination"], "image":job["image"],
               "mailboxes":len(accounts), "aliases":len(aliases), "compatible":sum(v for k,v in counts.items() if k != "unsupported"),
               "unsupported":counts["unsupported"], "schemes":dict(counts), "new_mailboxes":pending,
               "folders":sum(len(a["folders"]) for a in accounts.values()),
               "messages":sum(len(f["messages"]) for a in accounts.values() for f in a["folders"].values())}
    # Approval token binds sanitized inventory and destination metadata, not verifier bytes.
    metadata = [{"address": a, "scheme": norm_hash(v["verifier"])[0] if norm_hash(v["verifier"]) else "unsupported",
                 "folders": v["folders"]} for a,v in sorted(accounts.items())]
    summary["plan_sha256"] = digest([job, metadata, aliases, dst])
    summary["status"] = "BLOCKED_UNSUPPORTED" if counts["unsupported"] else "READY_FIXTURE_ONLY"
    return summary

def apply_fixture(job, src, dst, approved):
    plan = prepare(job, src, dst)
    check(plan["status"] == "READY_FIXTURE_ONLY" and approved == plan["plan_sha256"], "approval mismatch or unsupported")
    accounts, aliases, _ = inventory(src, job["domain"])
    # No destructive operations. Compare per-folder multisets; flag changes are
    # permitted only if the message SHA/date multiplicity matches uniquely.
    result = json.loads(json.dumps(dst))
    for addr, a in accounts.items():
        old = result["accounts"].get(addr, {"job_id":job["job_id"],"scheme":norm_hash(a["verifier"])[0],"folders":{}})
        check(set(old["folders"]).issubset(a["folders"]), "destination folder conflict")
        for name, f in old["folders"].items():
            before = collections.Counter(message(m) for m in f["messages"])
            after = collections.Counter(message(m) for m in a["folders"][name]["messages"])
            old_keys = collections.Counter((k[0], k[1]) for k in before.elements())
            new_keys = collections.Counter((k[0], k[1]) for k in after.elements())
            check(not (old_keys - new_keys), "source deletion or destination-only mail; stop")
            for k, count in old_keys.items():
                old_flags = collections.Counter(m[2] for m in before.elements() if m[:2] == k)
                new_flags = collections.Counter(m[2] for m in after.elements() if m[:2] == k)
                check(not (old_flags - new_flags) or (count == new_keys[k] == 1), "ambiguous duplicate flag change")
        result["accounts"][addr] = {"job_id":job["job_id"], "scheme":norm_hash(a["verifier"])[0], "folders":a["folders"]}
    result["aliases"].update(aliases)
    # Per-mailbox fixture reconciliation (metadata, not actual wire import).
    for addr, a in accounts.items():
        for name, f in a["folders"].items():
            g = result["accounts"][addr]["folders"][name]
            check(f["subscribed"] == g["subscribed"] and collections.Counter(map(message,f["messages"])) == collections.Counter(map(message,g["messages"])), "reconciliation mismatch")
    return result

def main():
    p = argparse.ArgumentParser(description=__doc__); p.add_argument("fixture")
    args = p.parse_args()
    try:
        with open(args.fixture, encoding="utf8") as f: data=json.load(f)
        check(set(data) == {"job", "source", "destination"}, "invalid fixture")
        print(json.dumps(prepare(data["job"], data["source"], data["destination"]), sort_keys=True))
    except (Rejected, ValueError, TypeError, KeyError, AttributeError, OSError):
        # Never print exception data, paths or inputs.
        print("Migration fixture rejected", file=sys.stderr); return 2
    return 0

if __name__ == "__main__": sys.exit(main())
