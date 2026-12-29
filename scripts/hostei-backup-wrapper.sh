#!/usr/bin/env bash
# Host root wrapper. The only resulting receipt is UPLOADED_UNVERIFIED.
set -euo pipefail
umask 077
[[ $EUID == 0 && $# == 3 ]] || { echo 'Uso: backup-wrapper.sh backup.py config.json state-dir' >&2; exit 2; }
script="$1"; config="$2"; state="$3"
[[ -d "$state" && ! -L "$state" && $(stat -c '%u %a' "$state") == '0 700' ]] || { echo 'Private root state directory required'; exit 2; }
tmp="$(mktemp "$state/.backup-receipt.XXXXXXXX")"
trap 'rm -f -- "$tmp"' EXIT
if python3 "$script" --config "$config" --run >"$tmp"; then
  mv -f -- "$tmp" "$state/last-uploaded-unverified.json"
  logger -t hostei-mail-backup -p daemon.notice 'BACKUP_UPLOADED_UNVERIFIED: independent recovery verification required'
else
  printf '%s\n' "$(date -u +%FT%TZ) BACKUP_FAILED; previous approved backup retained" > "$state/last-failed"
  logger -t hostei-mail-backup -p daemon.err 'BACKUP_FAILED: inspect restricted state/checkpoint and alert operator; previous approved backup retained'
  exit 1
fi
