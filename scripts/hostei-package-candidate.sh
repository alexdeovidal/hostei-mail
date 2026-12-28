#!/usr/bin/env bash
# GitHub-hosted CI only; creates software-only candidate bundle, no deploy.
set -euo pipefail
[[ "$GITHUB_ACTIONS" == true && "$RUNNER_ENVIRONMENT" == github-hosted ]]
[[ $# == 1 ]]
out="$1"
evidence="$out/evidence"
images="$out/images"
mkdir -p "$evidence" "$images"
umask 077
motor_source="$RUNNER_TEMP/hostei-server-source"
web_source="$RUNNER_TEMP/hostei-visual-source"
test "$(git -C "$motor_source" rev-parse HEAD)" = 64f953dd8326d7115c891a177df47ca559603240
test "$(git -C "$web_source" rev-parse HEAD)" = 39c6c1204d2cf6759e6c2e3d19eb537df096ccf3
[[ "$STALWART_IMAGE" == hostei-stalwart:64f953dd8326 && "$WEBMAIL_IMAGE" == hostei-webmail:39c6c1204d2c ]]
{
  printf 'workflow_run=%s\nworkflow_commit=%s\nrun_attempt=%s\nbuilt_utc=%s\n' "$GITHUB_RUN_ID" "$GITHUB_SHA" "$GITHUB_RUN_ATTEMPT" "$(date -u +%FT%TZ)"
  printf 'HOSTEI_SERVER_IMAGE=%s\nHOSTEI_WEBMAIL_IMAGE=%s\n' "$STALWART_IMAGE" "$WEBMAIL_IMAGE"
  printf 'HOSTEI_SERVER_IMAGE_ID=%s\n' "$(docker image inspect "$STALWART_IMAGE" --format '{{.Id}}')"
  printf 'HOSTEI_WEBMAIL_IMAGE_ID=%s\n' "$(docker image inspect "$WEBMAIL_IMAGE" --format '{{.Id}}')"
  printf 'motor_source=64f953dd8326d7115c891a177df47ca559603240\nwebmail_source=39c6c1204d2cf6759e6c2e3d19eb537df096ccf3\n'
  printf 'motor_arch=%s\n' "$(docker image inspect "$STALWART_IMAGE" --format '{{.Os}}/{{.Architecture}}')"
  printf 'webmail_arch=%s\n' "$(docker image inspect "$WEBMAIL_IMAGE" --format '{{.Os}}/{{.Architecture}}')"
} > "$evidence/IMAGE_IDS.txt"
cat "$evidence/IMAGE_IDS.txt"
grep -qx 'motor_arch=linux/amd64' "$evidence/IMAGE_IDS.txt"
grep -qx 'webmail_arch=linux/amd64' "$evidence/IMAGE_IDS.txt"
# Record resolved digests in BuildKit logs, including builder and runtime bases.
for name in motor webmail; do
  grep -E 'FROM .*@sha256:[0-9a-f]{64}' "$RUNNER_TEMP/hostei-$name-build.log" | sort -u > "$evidence/$name-base-digests.txt"
  test -s "$evidence/$name-base-digests.txt"
done
cp "$motor_source/Dockerfile.hostei" "$evidence/Dockerfile.motor"
cp "$web_source/Dockerfile" "$evidence/Dockerfile.webmail"
mkdir -p "$evidence/licenses/motor" "$evidence/licenses/webmail"
cp -r "$motor_source/LICENSES/." "$evidence/licenses/motor/"
cp "$web_source/LICENSE" "$web_source/NOTICE" "$evidence/licenses/webmail/"
printf '%s\n' \
  'Stalwart Community source: https://github.com/alexdeovidal/hostei-mail-server/tree/64f953dd8326d7115c891a177df47ca559603240' \
  'Hostei webmail source: https://github.com/alexdeovidal/hostei-mail/tree/39c6c1204d2cf6759e6c2e3d19eb537df096ccf3' \
  'Motor build flags: --no-default-features --features "rocks s3"; no Enterprise/Exchange.' \
  'Webmail build flags: NEXT_PUBLIC_DEFAULT_LOCALE=pt; NEXT_PUBLIC_HOSTEI_VISUAL=1; GIT_COMMIT pinned.' \
  'AGPL notices retained. Review dependency licenses from runtime and source SBOMs. Exact corresponding public source links are above.' \
  'License report is an inventory, not legal advice or release approval.' > "$evidence/SOURCE_AND_LICENSE.txt"

# Pin tool versions to signed immutable official Anchore releases. Verify archive
# against the release checksum list before executing; no unpinned install scripts.
tools="$RUNNER_TEMP/hostei-scan-tools"
mkdir -m 700 -p "$tools"
download_tool() {
  local name="$1" ver="$2" asset
  asset="$name"_"$ver"_linux_amd64.tar.gz
  local sums="$name"_"$ver"_checksums.txt
  local url="https://github.com/anchore/$name/releases/download/v$ver"
  curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --retry 3 -o "$tools/$asset" "$url/$asset"
  curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --retry 3 -o "$tools/$sums" "$url/$sums"
  (cd "$tools"; awk -v a="$asset" '$2==a || $2=="*"a {print; n++} END {if(n!=1) exit 1}' "$sums" | sha256sum -c -)
  tar -xzf "$tools/$asset" -C "$tools" "$name"
  "$tools/$name" version >> "$evidence/SCANNER_VERSIONS.txt"
  sha256sum "$tools/$asset" | sed "s|$tools/||" >> "$evidence/SCANNER_VERSIONS.txt"
}
download_tool syft 1.58.0
download_tool grype 0.124.0
export SYFT_CHECK_FOR_APP_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false
# Source SBOM explicitly complements binary cataloging (Rust static linking).
# Never include production credentials/data; only the two pristine source checkouts.
for name in motor webmail; do
  if [[ "$name" == motor ]]; then source="$motor_source"; image="$STALWART_IMAGE"; else source="$web_source"; image="$WEBMAIL_IMAGE"; fi
  "$tools/syft" scan "dir:$source" --exclude './.git/**' -o "syft-json=$evidence/$name-source.syft.json"
  docker image save "$image" -o "$RUNNER_TEMP/hostei-$name.tar"
  "$tools/syft" scan "docker-archive:$RUNNER_TEMP/hostei-$name.tar" -o "syft-json=$evidence/$name-runtime.syft.json" -o "spdx-json=$evidence/$name-runtime.spdx.json"
  "$tools/grype" "sbom:$evidence/$name-runtime.syft.json" -o json > "$evidence/$name-runtime.grype.json"
  "$tools/grype" "sbom:$evidence/$name-source.syft.json" -o json > "$evidence/$name-source.grype.json"
  gzip -n -1 < "$RUNNER_TEMP/hostei-$name.tar" > "$images/hostei-$name.tar.gz"
  rm "$RUNNER_TEMP/hostei-$name.tar"
done
"$tools/grype" db status > "$evidence/GRYPE_DB_STATUS.txt"
# Fail closed if scanner did not produce valid JSON; findings are collected
# and displayed rather than silently treating a candidate as production-approved.
python3 - "$evidence" <<'PY'
import collections, json, pathlib, sys
p=pathlib.Path(sys.argv[1])
lines=["CANDIDATE ONLY — manual vulnerability and license review required before traffic."]
for f in sorted(p.glob("*.grype.json")):
    d=json.loads(f.read_bytes())
    assert isinstance(d["matches"],list)
    counts=collections.Counter()
    blocked=[]
    for match in d["matches"]:
        vuln=match["vulnerability"]
        severity=vuln.get("severity","Unknown")
        counts[severity]+=1
        fixed=vuln.get("fix",{}).get("state")=="fixed"
        if severity=="Critical" or (severity=="High" and fixed):
            blocked.append((vuln.get("id"),match["artifact"].get("name"),match["artifact"].get("version"),severity,fixed))
    lines.append(f"{f.name}: {dict(counts)} | critical or fixable high: {len(blocked)}")
    for item in blocked[:25]:
        lines.append("  "+" | ".join(map(str,item)))
lines.append("Review every match; source lockfiles may include unshipped/dev dependencies; scanner coverage is not complete.")
report="\n".join(lines)+"\n"
(p/"SCAN_SUMMARY.txt").write_text(report)
print(report)
PY
(cd "$out"; find evidence images -type f -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS; sha256sum -c SHA256SUMS >/dev/null)
echo "Inner manifest SHA256: $(sha256sum "$out/SHA256SUMS" | cut -d' ' -f1)"
du -sh "$out"
