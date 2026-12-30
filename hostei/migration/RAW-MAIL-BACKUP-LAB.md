# Raw Maildir backup laboratory — HBOX AI

**Synthetic only.** No client records, passwords, production filesystem, provider or B2 access. This library has no production CLI or network transport. Release requires a separately approved source/tenant scope, authenticated version-pinned transport, recovery custody and actual restore validation. Do not use a published public-recipient ciphertext alone as proof of source identity.

## Verified compatibility

Final [CI 52735731244](https://github.com/alexdeovidal/hostei-mail/actions/runs/52735731244), head `5d6ebec54611711f800b24044a70606ab02a8566`, module blob `0ba00a71c400b2786b6644c746105ae088bab845`: both current and legacy jobs passed. Legacy pinned CentOS image digest `sha256:be65f488b7764ad3638f236b7b515b3678369a5124c47b8d32916d6487418ea4`, official archival GPG-checked RPMs Python 3.6.8-21.el7_9, OpenSSL 1.0.2k-fips-26.el7_9 and openssl-libs same release. This qualifies the tested build label and commands, not active FIPS mode or the customer's host patch level. It does not endorse installing unsupported OS packages in production. Current runner OpenSSL 3.5.5 also passed.

- Small algorithm probe parsed CMS structure proving RSA-OAEP SHA256 and MGF1-SHA256 with AES-256-CBC and separately wrapped 32-byte HMAC key. No `enc -K`, no symmetric secret in argument vector, no algorithm downgrade; keys passed through stdin or generated internally by OpenSSL.
- Legacy synthetic fixture: 2 encrypted shards, 19 records, 175,310,088 stored bytes, independent restoration verified raw file SHA256, exact bytes/paths, duplicate MIME in distinct paths, Maildir flags embedded in names, empty folders, metadata, UTF-8/raw-byte names, permissions and nanosecond mtime. Python RSS 21,048 KiB (current 28,040 KiB); child OpenSSL RSS not included, bounded ciphertext size but no whole-engine memory guarantee.
- Simulated interrupted export after first ciphertext receipt, independent local reader digest, exact removal of its own scratch only, contiguous receipt resume generates new shards only and refuses missing/false/mismatched proof.
- Explicit source closure verified file/record/logical/encoded/stored/shard totals and unchanged full metadata inventory.
- Separate metadata recipient encrypts RAM-only closure and independently restores it; wrong recipient/key, altered tag denied.
- Negative tests reject wrong cert/key, missing/duplicate shard, traversal/duplicate path, changed source path/content, symlink/hardlink, mutated ciphertext/tag and external SHA mismatch before decrypt. No incomplete manifest publication.

## Integration contract

Use a private source-side index and ciphertext spool (mode700 directory, 0600 files), source root already scoped by a separately reviewed operator plan. Never point it at a host home/data root containing unrelated records. Source inventory records every regular file and directory in that root, not a filtered message count. Account password verifiers, DB aliases, contacts, signatures, calendars, Sieve outside the selected tree, and configuration/credentials envelopes require separate explicitly authorized preservation.

```python
from hostei.migration import raw_mail_backup_lab as m
sid, count = m.snapshot(source, index)
with m.ro_index(index, sid) as db:
    records, files, logical = db.execute(
        "SELECT count(*),sum(CASE WHEN kind='f' THEN 1 ELSE 0 END),"
        "coalesce(sum(CASE WHEN kind='f' THEN size ELSE 0 END),0) FROM inventory"
    ).fetchone()
# Caller checks approved source/aggregate/storage budget before any put.
prior = tuple(transport.independently_verified_contiguous_receipts())
for receipt in m.export_shards(source, index, sid, spool, data_cert, data_pin,
                               128*m.MIB, prior, independent_reader_proof):
    transport.write_and_independently_verify_exact_version(receipt)
# Consume generator fully; separately run the explicit final read-only source gate.
receipts = transport.independently_verified_contiguous_receipts()
closure = m.source_closure(source, index, sid, receipts, 128*m.MIB)
payload = authenticated_manifest_bytes(closure, receipts) # RAM only, <=4MiB
meta_receipt = m.seal_manifest_bytes(payload, spool, sid,
                                    metadata_cert, metadata_pin, data_pin)
# Independently verify remote meta ciphertext and sign/authenticate exact closure
# ciphertext identity, snapshot, job, cert pins, retention and remote versions.
# Publish final authenticated manifest/receipt last; no source deletion.
```

Transport functions above are illustrative integration interfaces, not implemented here. A receipt for each ciphertext is exactly `{schema,snapshot,sequence,records,plain_bytes,stored_bytes,sha256,name}`; `name=shard-%08d.hraw`, sequence starts zero and must be continuous. `plain_bytes` includes framing, not just logical raw bytes. `source_closure` returns precisely `{schema,snapshot,records,files,logical_file_bytes,plain_bytes,stored_bytes,shards,receipts_sha256,source_unchanged}`; receipts SHA is SHA256 over canonical ASCII JSON receipt plus LF, in order. The separate closure receipt is `{schema,snapshot,plain_bytes,stored_bytes,sha256,name}` with distinguished exact name `closure.hmeta`. The caller owns version/readback, caps/retention, source-authentication signature, durable journal and immutable manifest publication. It must not provide a boolean for prior remote proof without independently reading exact version/hash and binding to job, source snapshot, cert and algorithm. Pending or ambiguous versions require reader-only resolution; no resend/regeneration. Local partial or existing unapproved final names fail O_EXCL. Failure leaves quarantine or ciphertext-only scratch, never auto-cleans source/remote.

Metadata data certificate separation is by independently pinned distinct certificate SHA256; operational custody must independently verify different private key material and recipient ownership, not merely different cert encoding. The source receives public recovery certificates only, recovery private keys remain in separate authorized custody. Never place credentials/verifiers in logs, argv, Git or plaintext transport. This envelope's HMAC authenticates ciphertext under a wrapped random key, but cannot prevent a holder of the public recipient cert from constructing a wholly new valid envelope. Independently sourced signed/pinned exact ciphertext receipts are mandatory, including explicit sequence/identity/binding.

## Recovery

Verify independently trusted source-authenticated ciphertext closure receipt, remote exact immutable version(s), expected external SHA and retention evidence before opening. `open_manifest_bytes(folder, receipt, sid, metadata_pin, data_pin, metadata_private_key)` returns metadata plaintext bytes only in memory. Validate authenticated manifest schema and exact expected source, receipt cardinality/sequence/cert scope, then `restore_shards(folder, receipts, sid, data_pin, data_private_key, new_private_destination, new_private_ledger)`. No overwrite or merge. Cipher SHA then HMAC checked before any shard decrypt; exact decrypted record digest/frame/snapshot checked before completion. Final recovered raw Maildir lives in a new private destination. On any failure keep quarantined; no DNS, live engine import or publication.

## Deliberate limits/gates

- 64–256MiB per ciphertext shard, up to 8,192 records/shard, max path count 2,000,000. Oversize single record stops; no splitting or truncating beyond format. Source path/tree depth bounded. No compression/dedup. Actual cryptographic and transport output cap must use stored bytes, not just source bytes.
- All regular file/directory records include original path bytes, raw content SHA, mode, uid/gid, inode/device/ctime/mtime and link count. Restore verifies exact record snapshot and writes independent raw files; it does not recreate original inode/ctime (OS generated). Atime is not preserved; source regular bytes are opened with O_NOATIME when permitted (fail closed if not), source directory reads may update access metadata as a filesystem side effect. No source modifications by application.
- Hardlinks, symlinks, mounted content or special files/modes fail closed; actual source must be inventoried or an explicitly validated scoped exception designed separately. No silent omissions. Root/source path identity and every stat are checked before/after reading plus complete pre/post metadata inventory; active source change requires new snapshot or approved delta, no false closure.
- Restore deliberately refuses differing uid/gid rather than silently chown or merge, and source root mode must be 0700 for exact private restore. Real multi-UID/GID or differing root mode requires separately approved explicit identity/mode mapping and validated isolated restore (not tested). Ensure local recovery disk enough for plaintext destination and quarantine. No client-specific ownership mapping in this lab.
- Python RSS measurement excludes OpenSSL subprocess; CMS decrypt may buffer ciphertext within bounded shard. Qualify aggregate resource/throughput and actual host OpenSSL patch/FIPS policy before use. Full-domain backup/restore, actual B2 immutable/versioned retention/reader/signature, independent key custody and budget enforcement are separate gates.

Primary reference: [OpenSSL 1.0.2 enc](https://docs.openssl.org/1.0.2/man1/enc/) explicitly lacks authenticated GCM/CCM mode; [pkeyutl](https://docs.openssl.org/1.0.2/man1/pkeyutl/) and tested exact CMS OAEP options supply wrapping; no plaintext AES key via shell argument. All cryptographic verification here is the tested native implementation plus stdlib HMAC, not a new cipher.
