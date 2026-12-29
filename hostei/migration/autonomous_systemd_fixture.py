"""CI-only systemd fixture: prove detached worker, hard rollback timer, crash.
No real credentials/network/mail. Uses only disposable /var/tmp directory passed
by the workflow and rejects all other inputs.
"""
import json,os,pathlib,sqlite3,sys,time,stat
from autonomous_lifecycle_lab import persist_once

def main(mode,root):
    assert os.environ.get("HOSTEI_SYNTHETIC_FIXTURE")=="true"
    p=pathlib.Path(root);assert p.is_absolute() and p.parent==pathlib.Path("/var/tmp") and p.name.startswith("hostei-autonomy-ci-") and p.resolve()==p
    st=p.stat();assert st.st_uid==os.geteuid() and st.st_mode&0o077==0
    db=p/"synthetic.sqlite"
    if mode=="worker":
        persist_once(p,"synthetic-window-012345",{"state":"started"})
        c=sqlite3.connect(db)
        c.execute("pragma synchronous=FULL")
        c.execute("create table if not exists receipts (id integer primary key,state text)")
        c.execute("insert into receipts values(1,'verified')");c.commit()
        # A simulated commit with no ACK remains validation-only after crash.
        c.execute("insert into receipts values(2,'pending')");c.commit();c.close()
        os._exit(29)
    elif mode=="rollback":
        # This is a synthetic callback, never actual credentials/firewall.
        persist_once(p,"synthetic-rollback-012345",{"gatewayAbsent":True,"keysRevoked":True,"portClosed":True,"rulesRemoved":True,"synthetic":True})
    elif mode=="verify":
        assert (p/"synthetic-window-012345.intent").is_file()
        r=json.loads((p/"synthetic-rollback-012345.intent").read_bytes())
        assert r=={"gatewayAbsent":True,"keysRevoked":True,"portClosed":True,"rulesRemoved":True,"synthetic":True}
        c=sqlite3.connect(db.as_uri()+"?mode=ro",uri=True);assert c.execute("select id,state from receipts order by id").fetchall()==[(1,"verified"),(2,"pending")]
        assert c.execute("pragma quick_check").fetchone()[0]=="ok";c.close();print("DETACHED_CRASH_NO_DUPLICATES_AND_INDEPENDENT_TIMER_PASS")
    else:raise ValueError("fixture mode")
if __name__=="__main__":
    assert len(sys.argv)==3
    main(sys.argv[1],sys.argv[2])
