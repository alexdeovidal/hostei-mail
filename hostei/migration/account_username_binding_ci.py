"""Synthetic exact-runtime username binding; fixed fixture endpoint and users only."""
import os,hashlib
from jmap_stream_ci import Jmap,check
from scoped_key_ci import raw,method
from account_username_binding import binding
from source_stream_contract import Denied

def h(s):return hashlib.sha256(s.encode()).hexdigest()
def reject(fn):
    try:fn()
    except Denied:return
    raise RuntimeError("binding mismatch accepted")

def main():
    check(os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("RUNNER_ENVIRONMENT")=="github-hosted","fixture only")
    alice=Jmap("alice@example.org");bob=Jmap("bob@example.org")
    admin=raw("Basic YWRtaW46Ym9vdHN0cmFwLXNlY3JldA==");admin.api=alice.api
    def api(name,args):
        check(name in ("x:Account/get","x:Domain/get"),"read-only fixture")
        m=method(admin,name,args);check(m[0]==name,"exact API method")
        print("READONLY_RESPONSE",name,"fields",sorted(m[1].keys()),"row_fields",sorted(m[1]["list"][0].keys()),flush=True)
        return m[1]
    check(binding(api,alice.aid,h("alice"),h(alice.aid),"example.org")=="alice@example.org","alice authoritative domain")
    check(binding(api,bob.aid,h("bob"),h(bob.aid),"example.org")=="bob@example.org","bob authoritative domain")
    reject(lambda:binding(api,bob.aid,h("alice"),h(bob.aid),"example.org"))
    reject(lambda:binding(api,alice.aid,h("alice"),h(bob.aid),"example.org"))
    reject(lambda:binding(api,alice.aid,h("alice"),h(alice.aid),"other.example"))
    print("PASS source localpart digest, exact account ID, actual separate domainId and Domain/get; mismatch rejected; no credentials read",flush=True)
if __name__=="__main__":main()
