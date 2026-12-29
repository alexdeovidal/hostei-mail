"""Pure staged Traefik dynamic configuration. Does not contact or mutate an origin.
The CORS patch is a separate object: merge ONLY exact field in existing middleware,
never load a second definition with the same name. All CI fixture names resolve
to loopback and no actual mail is contacted.
"""
import argparse
import ipaddress
import json
import re
from pathlib import Path

APEX = "hboxai.com"
LEGACY = "hmail.hostei.com.br"
JMAP = "mail.s03.com.br"
ADMIN = "admin.hboxai.com"
SOURCE = "464efb132f08389ed597a0499cdff3010734981a"
IMAGE_ID = "sha256:e5a95bc7e714d9b7e22ebc5cf58e371eb4c80244115fb7574079fc7b84162413"
TAG = "hostei-webmail:hboxai-464efb132f08"
ORIGINS = ["https://" + LEGACY, "https://" + APEX]
CORS = {
    "accessControlAllowOriginList": ORIGINS,
    "accessControlAllowMethods": ["GET", "HEAD", "POST", "OPTIONS"],
    "accessControlAllowHeaders": ["Authorization", "Content-Type", "Accept",
      "X-Requested-With", "Cache-Control", "Pragma", "X-JMAP-Request-Id",
      "If-None-Match", "Range"],
    "accessControlAllowCredentials": True,
    "accessControlMaxAge": 300,
    "addVaryHeader": True,
}
# No catch-all on admin, no public setup, management API or private health.
# Traefik URI normalization and existing app auth remain defense in depth.
DENY = "PathRegexp(`^/([A-Za-z0-9-]+/)?(admin|setup|api/(admin|setup|health))(/|$)`)"

def source_ranges(cidrs, *, fixture=False):
    if not isinstance(cidrs, list) or len(cidrs) < 1 or len(cidrs) > 200:
        raise ValueError("explicit Cloudflare edge CIDRs required")
    expected = []
    for raw in cidrs:
        n = ipaddress.ip_network(raw, strict=True)
        if not fixture and (not n.is_global or n.prefixlen < (12 if n.version == 4 else 28)):
            raise ValueError("only current public Cloudflare ranges, no catch-all/private CIDR")
        if fixture and str(n) not in ("127.0.0.1/32", "::1/128"):
            raise ValueError("fixture permits loopback only")
        expected.append(str(n))
    if len(set(expected)) != len(expected):
        raise ValueError("duplicate range")
    if not fixture and {ipaddress.ip_network(x).version for x in expected} != {4, 6}:
        raise ValueError("complete approved IPv4 and IPv6 Cloudflare ranges required")
    return expected

def build_edge(*, entrypoint, resolver, cidrs, www=False, fixture=False):
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", entrypoint):
        raise ValueError("read exact TLS entrypoint from existing proxy")
    if fixture:
        if resolver is not None:
            raise ValueError("fixture uses dedicated synthetic cert")
        backend = "http://127.0.0.1:13001"
    else:
        if resolver != "letsencrypt":
            raise ValueError("verify existing letsencrypt resolver/certificate before apply")
        backend = "http://hboxai-webmail:3000"
    tls = {} if fixture else {"certResolver": resolver}
    m = {
        "hboxai-edge-only": {"ipAllowList": {"sourceRange": source_ranges(cidrs, fixture=fixture)}},
        "hboxai-origin-headers": {"headers": {
            "customRequestHeaders": {"X-Forwarded-Host": APEX, "X-Forwarded-Proto": "https"},
            "customResponseHeaders": {"Cache-Control": "private, no-store"},
        }},
    }
    routers = {
        "hboxai-webmail": {
            "entryPoints": [entrypoint], "rule": f"Host(`{APEX}`) && !{DENY}",
            "service": "hboxai-webmail", "middlewares": ["hboxai-edge-only", "hboxai-origin-headers"],
            "tls": tls,
        }
    }
    if www:
        m["hboxai-www-redirect"] = {"redirectRegex": {
            "regex": r"^https://www\.hboxai\.com(:443)?/.*$", "replacement": "https://hboxai.com/",
            "permanent": False,
        }}
        routers["hboxai-www"] = {
            "entryPoints": [entrypoint], "rule": "Host(`www.hboxai.com`) && Path(`/`) && (Method(`GET`) || Method(`HEAD`))",
            "service": "noop@internal", "middlewares": ["hboxai-edge-only", "hboxai-www-redirect"],
            "tls": tls,
        }
    return {"http": {"routers": routers, "middlewares": m, "services": {
        "hboxai-webmail": {"loadBalancer": {"passHostHeader": True, "servers": [{"url": backend}]}}
    }}}

def merge_cors(current):
    """Fail closed on unexpected current shape, preserve every other field."""
    if not isinstance(current, dict):
        raise ValueError("exact inspected middleware headers required")
    for key, val in CORS.items():
        want = [ORIGINS[0]] if key == "accessControlAllowOriginList" else val
        if current.get(key) != want:
            raise ValueError("current CORS differs: " + key)
    return {**current, "accessControlAllowOriginList": list(ORIGINS)}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--entrypoint", required=True)
    p.add_argument("--resolver", required=True, choices=["letsencrypt"])
    p.add_argument("--cf-cidrs-json",required=True, type=Path)
    p.add_argument("--www",action="store_true")
    a=p.parse_args()
    # Output only template. At deployment verify source is the official, current
    # Cloudflare list; this parser checks shape, not ownership of addresses.
    print(json.dumps(build_edge(entrypoint=a.entrypoint,resolver=a.resolver,
      cidrs=json.loads(a.cf_cidrs_json.read_text()),www=a.www),indent=2))
if __name__=="__main__":main()
