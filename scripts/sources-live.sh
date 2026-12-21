#!/usr/bin/env bash
# One-off live check for the built-in connectors (not part of CI, and not a
# test of anything but "the real services still answer the way the connectors
# expect"): brings up the real stack under a unique project name, enables the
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
project="tt-live-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-sources-live.XXXXXX") || exit 1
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

echo "waiting for one run of each source (up to 3 minutes; the egress proxy holds a new policy for about 10 seconds)"
for _ in $(seq 1 90); do
  done_runs=$(sql "SELECT count(DISTINCT source_id) FROM tt.source_runs WHERE source_id LIKE 'live-%' AND status <> 'running'")
  [ "$done_runs" = 4 ] && break
  sleep 2
done
sql "SELECT r.source_id || ': ' || r.status || ', HTTP ' || coalesce(r.http_status::text, '-') || ', ' || r.items_new || ' new / ' || r.items_dup || ' duplicate; items stored: ' || (SELECT count(*) FROM tt.items i WHERE i.source_id = r.source_id) || coalesce('; error: ' || r.error, '')
  FROM tt.source_runs r WHERE r.id IN (SELECT min(id) FROM tt.source_runs WHERE source_id LIKE 'live-%' AND status <> 'running' GROUP BY source_id) ORDER BY r.source_id" | redact
echo
echo "newest item of each source (title only, from the public data):"
sql "SELECT source_id || ': ' || left(title, 90) FROM (SELECT DISTINCT ON (source_id) source_id, title FROM tt.items WHERE source_id LIKE 'live-%' ORDER BY source_id, published_at DESC NULLS LAST) t ORDER BY source_id" | redact
