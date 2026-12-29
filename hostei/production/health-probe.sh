#!/usr/bin/env bash
# Host-only external liveness/readiness monitor for loopback; no admin credentials.
set -euo pipefail
for url in http://127.0.0.1:18080/healthz/live http://127.0.0.1:18080/healthz/ready http://127.0.0.1:13000/api/health/live http://127.0.0.1:13000/api/health/ready; do
  curl --proto '=http' --fail --silent --show-error --max-time 8 "$url" >/dev/null || { echo "HOSTEI_HEALTH_FAILED (loopback probe)"; exit 1; }
done
echo "HOSTEI_HEALTH_OK (does not prove authenticated delivery)"
