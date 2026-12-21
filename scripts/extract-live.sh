#!/usr/bin/env bash
# One-off live check of extraction (local only, never CI): runs the real
# sources of sources-live.sh, waits for extraction, and prints counts per type and
# ten sampled IOCs of public data. Brings up the real stack under a unique project name, enables the
# four built-in kinds of source (CISA KEV, NVD, GitHub advisories and one real
# RSS feed) with no API keys, waits for one run of each through the egress
# proxy, and prints what each pulled (counts and run status only, never item
# text). Everything it creates is removed on exit, also on abort.
#
# Needs bash, Docker with Compose and the internet. Run it with:
#   scripts/sources-live.sh

set -o pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-extlive-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-extract-live.XXXXXX") || exit 1
export BUILDX_CONFIG="$scratch/buildx"
stack_up=0

cleanup() {
  status=$?
  trap - EXIT
  if [ "$stack_up" -eq 1 ]; then "${compose[@]}" down -v --remove-orphans >"$scratch/cleanup.log" 2>&1 || echo 'cleanup of the compose project failed' >&2; fi
  docker image rm "$project:local" "$project-postgres:local" "$project-smokescreen:local" >/dev/null 2>&1 || true
  rm -rf "$scratch"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cat >"$scratch/compose.live.yaml" <<YAML
services:
  web:
    image: $project:local
  worker:
    image: $project:local
  migrate:
    image: $project:local
  postgres:
    image: $project-postgres:local
  egress-proxy:
    image: $project-smokescreen:local
YAML
mkdir -p "$scratch/config" "$scratch/certs" "$scratch/secrets"
chmod 0755 "$scratch/config" "$scratch/certs"
port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])') || exit 1
export TT_CONFIG_DIR="$scratch/config" TT_CERTS_DIR="$scratch/certs" TT_CONFIG="$scratch/config/threattracker.yaml"
export TT_SECRETS_STORE="$scratch/secrets" TT_SECRETS_STAGE="$scratch/run-secrets"
export TT_BIND_ADDR=127.0.0.1 TT_PORT="$port"
export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="$repo_root/compose.yaml:$scratch/compose.live.yaml"
compose=(docker compose -p "$project" --project-directory "$repo_root" -f "$repo_root/compose.yaml" -f "$scratch/compose.live.yaml")
printf 'server:\n  bind_addr: 127.0.0.1\n  port: %s\n' "$port" >"$TT_CONFIG"
(umask 077 && env TT_SECRETS_PROVIDER=file "$repo_root/scripts/init.sh" >"$scratch/init.log" 2>&1) || { redact <"$scratch/init.log" | tail -n 20; exit 1; }
cat >>"$TT_CONFIG" <<'YAML'
sources:
  - {id: live-kev, name: CISA KEV, type: cisa-kev, enabled: true, interval: 6h, trust: 5}
  - {id: live-nvd, name: NVD, type: nvd-cve, enabled: true, interval: 2h, trust: 4}
  - {id: live-ghsa, name: GitHub advisories, type: github-advisories, enabled: true, interval: 1h, trust: 4}
  - {id: live-rss, name: CISA advisories feed, type: feed, url: "https://www.cisa.gov/cybersecurity-advisories/all.xml", enabled: true, interval: 1h, trust: 4}
YAML
chmod 0644 "$TT_CONFIG"
stack_up=1
echo "build and start (several minutes the first time)"
"${compose[@]}" build >"$scratch/build.log" 2>&1 || { redact <"$scratch/build.log" | tail -n 30; exit 1; }
"$repo_root/scripts/unlock.sh" >"$scratch/unlock.log" 2>&1 || { redact <"$scratch/unlock.log" | tail -n 30; exit 1; }
postgres_id=$("${compose[@]}" ps -aq postgres | head -n 1)
sql() { docker exec -i --user postgres "$postgres_id" psql -X -q -A -t -w -v ON_ERROR_STOP=1 -U postgres -d threattracker -c "$1" 2>&1 | tr -d '\r'; }

echo "waiting for the first runs and for extraction (up to 4 minutes)"
for _ in $(seq 1 120); do
  done_runs=$(sql "SELECT count(DISTINCT source_id) FROM tt.source_runs WHERE source_id LIKE 'live-%' AND status <> 'running'")
  pending=$(sql "SELECT count(*) FROM tt.items WHERE extracted_version = 0")
  [ "$done_runs" = 4 ] && [ "$pending" = 0 ] && break
  sleep 2
done
echo "items: $(sql 'SELECT count(*) FROM tt.items') (not yet extracted: $(sql 'SELECT count(*) FROM tt.items WHERE extracted_version = 0'))"
echo "cves linked: $(sql 'SELECT count(*) FROM tt.item_cves')  techniques: $(sql 'SELECT count(*) FROM tt.item_techniques')  actors: $(sql 'SELECT count(*) FROM tt.item_actors')"
echo "iocs by type (distinct values / links):"
sql "SELECT i.type || ': ' || count(DISTINCT i.id) || ' / ' || count(*) FROM tt.item_iocs l JOIN tt.iocs i ON i.id = l.ioc_id GROUP BY i.type ORDER BY i.type"
echo
echo "ten sampled IOCs (type, confidence, value, source item title):"
sql "SELECT i.type || ' | ' || round(l.confidence::numeric, 2) || ' | ' || left(i.value_norm, 80) || ' | ' || left(t.title, 50) FROM tt.item_iocs l JOIN tt.iocs i ON i.id = l.ioc_id JOIN tt.items t ON t.id = l.item_id WHERE i.type NOT IN ('location') ORDER BY md5(i.value_norm) LIMIT 10"
