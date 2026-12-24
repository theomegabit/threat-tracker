#!/usr/bin/env bash
# One-off live check of the Hacker News and Bluesky discussion clients (local
# only, never CI): brings up the real stack (a real build, no test hooks) under
# a unique project name, stores one item that mentions CVE-2021-44228, turns on
# Hacker News and Bluesky (neither needs a key) and waits for their first pass.
# It then prints how many posts each stored, and how many the same APIs return
# when asked directly with curl, so the two can be compared by eye. Everything
# it creates is removed on exit, also on abort. It prints counts, state and
# post links only.
#
# Needs bash, Docker with Compose, python3, curl and the internet. Run it with:
#   scripts/discussion-live.sh

set -o pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-disclive-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-discussion-live.XXXXXX") || exit 1
export BUILDX_CONFIG="$scratch/buildx"
stack_up=0
cve=CVE-2021-44228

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
cp "$TT_CONFIG" "$scratch/init.yaml"
chmod 0644 "$TT_CONFIG"
stack_up=1
echo "build and start (several minutes the first time)"
"${compose[@]}" build >"$scratch/build.log" 2>&1 || { redact <"$scratch/build.log" | tail -n 30; exit 1; }
"$repo_root/scripts/unlock.sh" >"$scratch/unlock.log" 2>&1 || { redact <"$scratch/unlock.log" | tail -n 30; exit 1; }
postgres_id=$("${compose[@]}" ps -aq postgres | head -n 1)
sql() { docker exec -i --user postgres "$postgres_id" psql -X -q -A -t -w -v ON_ERROR_STOP=1 -U postgres -d threattracker -c "$1" 2>&1 | tr -d '\r'; }

# One item that mentions the CVE, stored before the integrations are turned on.
sql "BEGIN;
INSERT INTO tt.cves (cve_id, cvss_v3, kev) VALUES ('$cve', 10.0, true);
INSERT INTO tt.items (source_id, canonical_url, url_hash, content_hash, title, title_norm, published_at, fetched_at, extracted_version)
  VALUES ('live', 'https://example.org/log4shell', sha256('u'), sha256('c'), 'Log4Shell', 'log4shell', now(), now(), 1);
INSERT INTO tt.item_cves (item_id, item_fetched_at, cve_id) SELECT i.id, i.fetched_at, c.id FROM tt.items i, tt.cves c;
COMMIT;" >/dev/null || { echo 'could not store the item' >&2; exit 1; }
{
  cat "$scratch/init.yaml"
  printf 'integrations:\n  hackernews: {enabled: true, interval: 30m, daily_cap: 20, lookback: 7d}\n  bluesky: {enabled: true, interval: 30m, daily_cap: 20, lookback: 7d}\n'
} >"$scratch/config/.new" && chmod 0644 "$scratch/config/.new" && mv "$scratch/config/.new" "$TT_CONFIG"

echo "waiting for the first pass (up to 2 minutes)"
for _ in $(seq 1 60); do
  [ "$(sql "SELECT count(*) FROM tt.integration_state WHERE integration_id IN ('hackernews','bluesky') AND last_run_at IS NOT NULL")" = 2 ] && sleep 3 && break
  sleep 2
done
echo "integration_state:"
sql "SELECT integration_id || ': calls_today=' || calls_today || ' last_error=' || coalesce(last_error, '-') FROM tt.integration_state ORDER BY 1"
echo "stored by the worker (through the egress proxy):"
sql "SELECT platform || ': ' || count(*) || ' posts for $cve' FROM tt.discussions WHERE group_key = '$cve' GROUP BY platform ORDER BY platform"
sql "SELECT platform || ' | ' || coalesce(score::text, '-') || ' | ' || left(coalesce(title, ''), 60) || ' | ' || url FROM tt.discussions WHERE group_key = '$cve' ORDER BY platform, score DESC NULLS LAST LIMIT 6"

echo "asked directly with curl:"
hn=$(curl -sS --max-time 40 "https://hn.algolia.com/api/v1/search_by_date?query=$cve&tags=story&hitsPerPage=25" | python3 -I -c 'import json,sys; print(len(json.load(sys.stdin)["hits"]))')
echo "hackernews: $hn hits"
bs=$(curl -sS --max-time 40 "https://api.bsky.app/xrpc/app.bsky.feed.searchPosts?q=$cve&limit=25&sort=latest" | python3 -I -c 'import json,sys; print(len(json.load(sys.stdin)["posts"]))')
echo "bluesky: $bs posts"
