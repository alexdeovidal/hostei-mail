#!/usr/bin/env bash
# Builds candidates on an isolated AMD64 builder; no deployment, push, or DNS.
set -euo pipefail
[[ $(uname -m) == x86_64 ]] || { echo "Use builder AMD64 compatível com a VPS"; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
source "$here/sources.lock"
work="$(mktemp -d -t hostei-build.XXXXXXXX)"
trap 'rm -rf -- "$work"' EXIT
checkout() {
  git init -q "$2"
  git -C "$2" remote add origin "$1"
  git -C "$2" fetch --depth=1 origin "$3"
  git -C "$2" checkout --detach FETCH_HEAD
  [[ $(git -C "$2" rev-parse HEAD) == "$3" ]]
}
checkout https://github.com/alexdeovidal/hostei-mail-server.git "$work/motor" "$MOTOR_COMMIT"
checkout https://github.com/alexdeovidal/hostei-mail.git "$work/webmail" "$WEBMAIL_COMMIT"
docker build -f "$work/motor/Dockerfile.hostei" -t "$MOTOR_IMAGE" "$work/motor"
docker build -t "$WEBMAIL_IMAGE" --build-arg NEXT_PUBLIC_DEFAULT_LOCALE=pt \
  --build-arg NEXT_PUBLIC_HOSTEI_VISUAL=1 --build-arg GIT_COMMIT="$WEBMAIL_COMMIT" "$work/webmail"
printf 'HOSTEI_SERVER_IMAGE_ID=%s\n' "$(docker image inspect "$MOTOR_IMAGE" --format '{{.Id}}')"
printf 'HOSTEI_WEBMAIL_IMAGE_ID=%s\n' "$(docker image inspect "$WEBMAIL_IMAGE" --format '{{.Id}}')"
echo "Candidatas locais; revisar CI, SBOM, vulnerabilidades e IDs antes de transferir."
