#!/bin/bash
# Explicit synthetic-only host test. No credentials, mails, firewall, Docker,
# provider or real service mutations. Creates only disposable test units.
set -euo pipefail
test "$(id -u)" = 0
test "${HOSTEI_INERT_FIXTURE:-}" = true
test "$#" = 2
candidate="$1"
id="$2"
[[ "$id" =~ ^hostei-inert-autonomy-[a-z0-9-]{8,64}$ ]]
[[ "$candidate" = /* ]] && test "$(realpath "$candidate")" = "$candidate"
test "$(stat -c '%u:%a' "$candidate")" = 0:700
test "$(cat /proc/1/comm)" = systemd
# The operator must have checked the full exact candidate/fixture blob pin set.
root="/var/tmp/$id"
test ! -e "$root"
for suffix in '' '-drain' '-hard' '-same' '-mismatch'; do
  for ext in service timer; do test ! -e "/etc/systemd/system/$id$suffix.$ext"; done
done
created=()
cleanup() {
  # No wildcard, exact units created by this process only. Preserve local
  # synthetic evidence dir, without any customer/secret data.
  for u in "${created[@]}"; do systemctl disable --now "$u" >/dev/null 2>&1 || true; done
  for u in "${created[@]}"; do rm -f "/etc/systemd/system/$u"; done
  systemctl daemon-reload
}
trap cleanup EXIT
export PYTHONDONTWRITEBYTECODE=1 HOSTEI_INERT_FIXTURE=true
python3 "$candidate/inert_host_fixture.py" "$root"
read -r rb same mismatch drain expire < <(python3 - "$root" <<'PY'
import sys,json,pathlib
p=pathlib.Path(sys.argv[1]);o=json.loads((p/"pins.json").read_text())
print(o["rollback"],o["same"],o["mismatch"],o["drain"],o["expire"])
PY
)
unit() {
  local label="$1" entry="$2" args="$3"
  local name="$id$label.service"
  test ! -e "/etc/systemd/system/$name"
  created+=("$name")
  cat > "/etc/systemd/system/$name" <<EOF
[Unit]
Description=Disposable Hostei synthetic inert fixture
[Service]
Type=oneshot
Restart=no
Environment=HOSTEI_AUTONOMOUS_APPROVED=true
Environment=PYTHONDONTWRITEBYTECODE=1
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$root
TimeoutStartSec=25
ExecStart=/usr/bin/python3 $candidate/$entry $args
EOF
}
timer() {
  local label="$1" epoch="$2"
  local name="$id$label.timer"
  test ! -e "/etc/systemd/system/$name"
  created+=("$name")
  local utc
  utc="$(date -u -d "@$epoch" '+%Y-%m-%d %H:%M:%S UTC')"
  cat > "/etc/systemd/system/$name" <<EOF
[Unit]
Description=Disposable Hostei synthetic persistent absolute timer
[Timer]
OnCalendar=$utc
Persistent=true
AccuracySec=1s
Unit=$id.service
[Install]
WantedBy=timers.target
EOF
}
unit '' autonomous_entrypoint.py "rollback $root/rollback-plan.json $rb $id"
unit '-same' boot_recovery_candidate.py "$root/boot-same.json $same"
unit '-mismatch' boot_recovery_candidate.py "$root/boot-mismatch.json $mismatch"
timer '-drain' "$drain"
timer '-hard' "$expire"
for u in "${created[@]}"; do systemd-analyze verify "/etc/systemd/system/$u"; done
systemctl daemon-reload
systemctl start "$id-same.service"
test "$(systemctl show "$id-same.service" -p ExecMainStatus --value)" = 0
test ! -e "$root/synthetic-marker"
test ! -e "$root/evidence.json"
systemctl start "$id-mismatch.service"
test "$(systemctl show "$id-mismatch.service" -p ExecMainStatus --value)" = 0
test "$(wc -c < "$root/synthetic-marker")" = 1
test -f "$root/evidence.json"
# Both timers remain armed after boot-guard proof. They independently repeat
# the exact synthetic callback. No same-window APPEND or real gateway exists.
systemctl enable --now "$id-drain.timer" "$id-hard.timer"
for t in "$id-drain.timer" "$id-hard.timer"; do
  test "$(systemctl show "$t" -p Persistent --value)" = yes
  systemctl is-active --quiet "$t"
done
for i in $(seq 1 90); do
  if [ "$(wc -c < "$root/synthetic-marker")" = 3 ]; then break; fi
  sleep 1
done
test "$(wc -c < "$root/synthetic-marker")" = 3
test "$(systemctl show "$id.service" -p ExecMainStatus --value)" = 0
test "$(systemctl show "$id.service" -p NRestarts --value)" = 0
python3 - "$root" <<'PY'
import pathlib,sys,json
p=pathlib.Path(sys.argv[1]);e=json.loads((p/"evidence.json").read_text())
assert e["window"]==p.name and e["pending"]==1 and e["verified"]==1
assert e["manifest_hash"]=="a"*64 and all(e[k] is True for k in ("keys_revoked","gateway_absent","port_closed","rules_removed","motor_unchanged"))
assert (p/"evidence.json").stat().st_mode&0o777==0o600
print("INERT_SYNTHETIC_ONLY_SAME_BOOT_NOOP_MISMATCH_AND_TWO_TIMERS_PASS",flush=True)
PY
cleanup
trap - EXIT
for u in "${created[@]}"; do test ! -e "/etc/systemd/system/$u"; done
echo INERT_ONLY_UNITS_REMOVED
