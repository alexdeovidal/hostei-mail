"""CI-only host-side monitor of loopback Moto, no production adapter.
Only the synthetic bucket, test keys and local fixture directory are used.
"""
import json
import os
from pathlib import Path
import sys
import time
import boto3
from botocore.config import Config
from autonomous_storage_guard import publish_status

def main():
    assert os.getenv("GITHUB_ACTIONS") == "true" and os.geteuid() == 0
    assert len(sys.argv) == 4
    directory = Path(sys.argv[1])
    assert directory.is_absolute() and directory.resolve() == directory
    assert directory.name == "storage-monitor" and directory.parent.name.startswith("tmp")
    window = sys.argv[2]
    deadline = int(sys.argv[3])
    assert time.time_ns() < deadline < time.time_ns() + 3600_000_000_000
    directory.mkdir(mode=0o755)
    client = boto3.client("s3", endpoint_url="http://127.0.0.1:5000", region_name="us-east-1",
                          aws_access_key_id="test", aws_secret_access_key="test",
                          config=Config(connect_timeout=2, read_timeout=3, retries={"max_attempts":0},
                                        s3={"addressing_style":"path"}))
    seq=0; versions=markers=latest=0
    while time.time_ns() < deadline and not (directory.parent / "stop-monitor").exists():
        start=time.time_ns()
        try:
            v=d=l=0; pages=0
            for page in client.get_paginator("list_object_versions").paginate(Bucket="hostei-stress-blobs"):
                pages+=1
                assert pages<=10
                v+=len(page.get("Versions",[]))
                d+=len(page.get("DeleteMarkers",[]))
                l+=sum(x.get("IsLatest") is True for x in page.get("Versions",[]))
            versions,markers,latest=v,d,l
            ok=True
        except Exception:
            ok=False
        end=time.time_ns()
        if end>=deadline:break
        seq+=1
        publish_status(directory,{"windowId":window,"deadlineNs":deadline,"sequence":seq,
                       "startedNs":start,"finishedNs":end,"versions":versions,
                       "deleteMarkers":markers,"latest":latest,"ok":ok})
        if not ok:break
        time.sleep(.5)
    print("SYNTHETIC_STORAGE_MONITOR_SCANS",seq,flush=True)

if __name__ == "__main__":
    main()
