#!/usr/bin/env python3
"""Render the B2 plan with environment references, never literal credentials."""
import argparse
import json
import re

p=argparse.ArgumentParser(description=__doc__)
p.add_argument("--bucket",required=True,help="Existing private pilot bucket")
p.add_argument("--region",required=True,help="Exact region from the B2 console")
a=p.parse_args()
if not re.fullmatch(r"[a-z0-9-]{6,63}",a.bucket) or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)+",a.region):
    p.error("Invalid B2 bucket or region")
endpoint="https://s3."+a.region+".backblazeb2.com"
print(json.dumps({"@type":"update","object":"BlobStore","value":{
    "@type":"S3","bucket":a.bucket,
    "region":{"@type":"Custom","url":endpoint,"region":a.region},
    "accessKeyId":{"@type":"EnvironmentVariable","variableName":"B2_APP_KEY_ID"},
    "secretKey":{"@type":"EnvironmentVariable","variableName":"B2_APP_KEY"},
    "sessionToken":{"@type":"None"},
    "verifyAfterWrite":True,"allowInvalidCerts":False,"timeout":30000,"maxRetries":3
}},separators=(",",":")))
