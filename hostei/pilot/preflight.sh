#!/usr/bin/env bash
# Read-only preflight. Never starts/restarts services, prints secrets, or touches DNS.
set -euo pipefail
[[ $# -eq 1 ]] || { echo "Uso: bash hostei/pilot/preflight.sh /arquivo/privado/pilot.env" >&2; exit 2; }
env_file="$(realpath "$1")"
here="$(cd "$(dirname "$0")" && pwd)"
[[ -f "$env_file" ]] || { echo "Arquivo de ambiente não encontrado" >&2; exit 2; }
# Prevent accidental placement of secrets inside checkout.
case "$env_file" in "$(realpath "$here/../..")"/*) echo "Arquivo deve ficar fora do Git" >&2; exit 2;; esac
# Reject group/world read or write permissions.
mode="$(stat -c '%a' "$env_file")"
(( (8#$mode & 077) == 0 )) || { echo "Arquivo de ambiente deve ser privado (0600)" >&2; exit 2; }
docker version --format '{{.Server.Version}}'
docker compose version
docker compose --env-file "$env_file" -f "$here/compose.private.yml" config --quiet
# Config JSON (contains runtime secrets) flows directly to parser; no log/disk output.
docker compose --env-file "$env_file" -f "$here/compose.private.yml" config --format json |
  python3 "$here/validate_config.py" "$env_file"
printf '\nEspaço /var/lib/docker ou filesystem raiz:\n'
df -h /var/lib/docker 2>/dev/null || df -h /
printf '\nMemória:\n'
free -h
printf '\nPortas locais atuais (não são alteradas):\n'
ss -lnt | awk 'NR==1 || $4 ~ /:(18080|13000|1587|1993)$/'
echo "Preflight de estrutura aprovado; ainda não valida TLS, B2 ou entrega."
