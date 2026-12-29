#!/usr/bin/env bash
set -euo pipefail
[[ "$GITHUB_ACTIONS" == true && "$RUNNER_ENVIRONMENT" == github-hosted ]]
p="$RUNNER_TEMP/hostei-hardening"
out="$p/output"
e="$out/evidence"
tools="$p/tools"
mkdir -p "$tools"
download_tool() {
  local name="$1" ver="$2" asset
  asset="$name"_"$ver"_linux_amd64.tar.gz
  local sums="$name"_"$ver"_checksums.txt
  local url="https://github.com/anchore/$name/releases/download/v$ver"
  curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --retry 3 -o "$tools/$asset" "$url/$asset"
  curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --retry 3 -o "$tools/$sums" "$url/$sums"
  (cd "$tools"; awk -v a="$asset" '$2==a || $2=="*"a {print; n++} END {if(n!=1) exit 1}' "$sums" | sha256sum -c -)
  tar -xzf "$tools/$asset" -C "$tools" "$name"
  "$tools/$name" version >> "$e/SCANNER_VERSIONS.txt"
  sha256sum "$tools/$asset" | sed "s|$tools/||" >> "$e/SCANNER_VERSIONS.txt"
}
download_tool syft 1.58.0
download_tool grype 0.124.0
export SYFT_CHECK_FOR_APP_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false
docker save -o "$p/motor.tar" hostei-stalwart:hardened-candidate
"$tools/syft" scan "docker-archive:$p/motor.tar" -o "syft-json=$e/motor-runtime.syft.json" -o "spdx-json=$e/motor-runtime.spdx.json"
"$tools/grype" "sbom:$e/motor-runtime.syft.json" -o json > "$e/motor-runtime.grype.json"
gzip -n -1 < "$p/motor.tar" > "$out/images/hostei-motor.tar.gz"
# The unchanged webmail archive is byte-for-byte original. Re-scan exact bytes.
cp "$p/input/images/hostei-webmail.tar.gz" "$out/images/hostei-webmail.tar.gz"
gzip -dc "$out/images/hostei-webmail.tar.gz" > "$p/webmail.tar"
"$tools/syft" scan "docker-archive:$p/webmail.tar" -o "syft-json=$e/webmail-runtime.syft.json" -o "spdx-json=$e/webmail-runtime.spdx.json"
"$tools/grype" "sbom:$e/webmail-runtime.syft.json" -o json > "$e/webmail-runtime.grype.json"
# Same source SBOMs, fresh scan database; no suppression of optional finding.
for name in motor webmail; do
  cp "$e/original/$name-source.syft.json" "$e/$name-source.syft.json"
  "$tools/grype" "sbom:$e/$name-source.syft.json" -o json > "$e/$name-source.grype.json"
done
"$tools/grype" db status > "$e/GRYPE_DB_STATUS.txt"
python3 - "$e" <<'PY'
import collections,json,pathlib,sys
p=pathlib.Path(sys.argv[1])
bom=json.loads((p/"motor-runtime.syft.json").read_bytes())
packages={x["name"] for x in bom["artifacts"]}
assert packages, "Empty SBOM"
assert "libc6" in packages, "Distroless package inventory missing libc"
bad=sorted(n for n in packages if n=="curl" or n.startswith("libcurl") or n=="perl" or n.startswith("perl-base"))
assert not bad, bad
print("Runtime package inventory confirms absence of curl, libcurl, perl/perl-base.")
lines=["CANDIDATE ONLY; no findings suppressed, manual release review required."]
for f in sorted(p.glob("*.grype.json")):
    d=json.loads(f.read_bytes())
    assert isinstance(d["matches"],list)
    c=collections.Counter()
    blockers=[]
    for x in d["matches"]:
        v=x["vulnerability"]
        severity=v.get("severity","Unknown")
        c[severity]+=1
        fixed=v.get("fix",{}).get("state")=="fixed"
        if severity=="Critical" or (severity=="High" and fixed):
            blockers.append((v.get("id"),x["artifact"].get("name"),x["artifact"].get("version"),severity,fixed))
    lines.append(f"{f.name}: {dict(c)} | critical or fixable high: {len(blockers)}")
    for item in blockers:
        lines.append("  "+" | ".join(map(str,item)))
lines.append("Source scanner is not a feature-tree resolver; see selected-cargo-tree.txt and LZ4_FEATURE_EVIDENCE.txt; retain raw source findings.")
text="\n".join(lines)+"\n"
(p/"SCAN_SUMMARY.txt").write_text(text)
print(text)
PY
(cd "$out"; find evidence images -type f -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS; sha256sum -c SHA256SUMS >/dev/null)
echo "Inner manifest SHA256: $(sha256sum "$out/SHA256SUMS" | cut -d' ' -f1)"
