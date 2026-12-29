#!/usr/bin/env python3
"""Print non-secret production plan only; never applies it."""
import argparse,json,re
p=argparse.ArgumentParser(description=__doc__)
p.add_argument("--bucket",required=True)
p.add_argument("--region",required=True)
p.add_argument("--blob-key-id",required=True)
p.add_argument("--backup-key-id",required=True)
a=p.parse_args()
assert re.fullmatch(r"[a-z0-9-]{6,63}",a.bucket)
assert re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)+",a.region)
assert a.blob_key_id!=a.backup_key_id and all(re.fullmatch(r"[A-Za-z0-9_-]{1,128}",x) for x in (a.blob_key_id,a.backup_key_id))
def plan(object,value):
    print(json.dumps({"@type":"update","object":object,"value":value},separators=(",",":")))
plan("BlobStore",{"@type":"S3","bucket":a.bucket,"keyPrefix":"production/",
    "region":{"@type":"Custom","url":"https://s3."+a.region+".backblazeb2.com","region":a.region},
    "accessKeyId":{"@type":"EnvironmentVariable","variableName":"B2_APP_KEY_ID"},
    "secretKey":{"@type":"EnvironmentVariable","variableName":"B2_APP_KEY"},
    "sessionToken":{"@type":"None"},"verifyAfterWrite":True,"allowInvalidCerts":False,
    "timeout":30000,"maxRetries":3})
plan("Email",{"blobEncryptionKey":a.blob_key_id})
plan("FileStorage",{"blobEncryptionKey":a.blob_key_id})
plan("DataRetention",{"backupTarget":{"@type":"FileSystem","path":"/backup"},
    "backupCompression":"zstd","backupVerify":"full","backupEncryptionKey":a.backup_key_id})
