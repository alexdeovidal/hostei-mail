#!/usr/bin/env bash
set -euo pipefail
[[ "$GITHUB_ACTIONS" == true && "$RUNNER_ENVIRONMENT" == github-hosted ]]
p="$RUNNER_TEMP/hostei-hardening"
input="$p/input"
ctx="$p/context"
out="$p/output"
mkdir -p "$input" "$ctx/config" "$ctx/data" "$out/evidence" "$out/images"
# ZIP digest from independent publisher job + API metadata. Action already
# validates server digest; separately verify against fixed reviewed digest.
mapfile -t zips < <(find "$p/download" -type f -name '*.zip')
[[ "${#zips[@]}" == 1 ]]
printf '%s  %s\n' 0dbf385fc210dff1d8ebc26ea222c84fdf476142573f93291877b4249490c5fc "${zips[0]}" | sha256sum -c -
python3 - "${zips[0]}" "$input" <<'PY'
import pathlib, stat, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    for item in z.infolist():
        parts=pathlib.PurePosixPath(item.filename)
        assert not parts.is_absolute() and ".." not in parts.parts
        assert not stat.S_ISLNK((item.external_attr>>16)&0o177777)
    z.extractall(sys.argv[2])
PY
(cd "$input"; printf '%s  %s\n' 8aa33e42b556426a5a27b423c8aa43bd1158e987b7e3002441656a6615750fe4 SHA256SUMS | sha256sum -c -; sha256sum -c SHA256SUMS >/dev/null)
docker load -i "$input/images/hostei-motor.tar.gz"
docker load -i "$input/images/hostei-webmail.tar.gz"
[[ "$(docker image inspect hostei-stalwart:64f953dd8326 --format '{{.Id}}')" == sha256:d640cd5e9613b95d4b695a9e20856dcbe5c37bcef4515122cd082fe41f02d972 ]]
[[ "$(docker image inspect hostei-webmail:39c6c1204d2c --format '{{.Id}}')" == sha256:5494c2f1266c4a3ca07612f9dbc0ff3e2e043c534598e24581c6e05ddbb3a81c ]]
cp "$input/SHA256SUMS" "$out/evidence/ORIGINAL_SHA256SUMS"
cp -r "$input/evidence" "$out/evidence/original"
printf '%s\n' "artifact_id=18100886547" "run_id=52405983907" \
  "zip_sha256=0dbf385fc210dff1d8ebc26ea222c84fdf476142573f93291877b4249490c5fc" \
  "workflow_commit=11b58d891b5bda04bd1939eca46483b67c1353b9" > "$out/evidence/ORIGINAL_ARTIFACT.txt"

# ldd inspection of original runtime, never relink or rebuild the software.
docker run --rm --entrypoint ldd hostei-stalwart:64f953dd8326 /usr/local/bin/stalwart | tee "$out/evidence/original-ldd.txt"
original=$(docker create hostei-stalwart:64f953dd8326)
docker cp "$original:/usr/local/bin/stalwart" "$ctx/stalwart"
docker rm -v "$original"
sha256sum "$ctx/stalwart" | cut -d' ' -f1 > "$out/evidence/BINARY_SHA256.txt"

# Official distroless base by resolved immutable digest, signed by upstream.
docker pull --platform linux/amd64 gcr.io/distroless/cc-debian13:nonroot
base=$(docker image inspect gcr.io/distroless/cc-debian13:nonroot --format '{{index .RepoDigests 0}}')
[[ "$base" =~ ^gcr.io/distroless/cc-debian13@sha256:[0-9a-f]{64}$ ]]
printf '%s\n' "$base" > "$out/evidence/HARDENED_BASE_DIGEST.txt"
cosign verify --certificate-oidc-issuer https://accounts.google.com \
    --certificate-identity keyless@distroless.iam.gserviceaccount.com "$base" > "$out/evidence/DISTROLESS_SIGNATURE.json"
# Retain base users/groups; append service UID/GID if absent, verify uniqueness.
container=$(docker create --platform linux/amd64 "$base" /unused)
docker cp "$container:/etc/passwd" "$ctx/passwd"
docker cp "$container:/etc/group" "$ctx/group"
docker cp "$container:/etc/ssl/certs/ca-certificates.crt" "$p/ca.crt"
docker rm "$container"
test "$(grep -c 'BEGIN CERTIFICATE' "$p/ca.crt")" -gt 50
if grep -Eq '(^stalwart:|^[^:]*:[^:]*:2000:)' "$ctx/passwd"; then echo 'UID conflict'; exit 1; fi
if grep -Eq '(^stalwart:|^[^:]*:[^:]*:2000:)' "$ctx/group"; then echo 'GID conflict'; exit 1; fi
printf '\nstalwart:x:2000:2000:Hostei Mail:/var/lib/stalwart:/sbin/nologin\n' >> "$ctx/passwd"
printf '\nstalwart:x:2000:\n' >> "$ctx/group"
touch "$ctx/config/.keep" "$ctx/data/.keep"
cp hostei/hardening/Dockerfile "$ctx/Dockerfile"
cp hostei/hardening/Dockerfile "$out/evidence/Dockerfile.hardened"
docker build --platform linux/amd64 --build-arg BASE="$base" -t hostei-stalwart:hardened-candidate "$ctx"
# Loader --list is the distroless equivalent of ldd, cannot rely on shell scripts.
docker run --rm --entrypoint /lib64/ld-linux-x86-64.so.2 hostei-stalwart:hardened-candidate --list /usr/local/bin/stalwart | tee "$out/evidence/hardened-ldd.txt"
if grep -q 'not found' "$out/evidence/hardened-ldd.txt"; then exit 1; fi
new=$(docker create hostei-stalwart:hardened-candidate)
docker cp "$new:/usr/local/bin/stalwart" "$p/hardened-binary"
docker rm -v "$new"
cmp "$ctx/stalwart" "$p/hardened-binary"
printf 'HOSTEI_SERVER_IMAGE=hostei-stalwart:hardened-candidate\nHOSTEI_SERVER_IMAGE_ID=%s\nHOSTEI_WEBMAIL_IMAGE=hostei-webmail:39c6c1204d2c\nHOSTEI_WEBMAIL_IMAGE_ID=%s\n' \
  "$(docker image inspect hostei-stalwart:hardened-candidate --format '{{.Id}}')" \
  "$(docker image inspect hostei-webmail:39c6c1204d2c --format '{{.Id}}')" > "$out/evidence/IMAGE_IDS.txt"
cat "$out/evidence/IMAGE_IDS.txt"
cat "$out/evidence/BINARY_SHA256.txt"
