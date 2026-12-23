#!/usr/bin/env bash
# End-to-end proof for the widget catalog (design §8.2, §8.3): every widget that
# has data renders the fixture's numbers and they equal an independent SQL
# answer; Count expands into linked items; each shared filter changes results
# correctly; the per-widget grouping mode; a timeline bar click lists that bar's
# items; a newly stored item and an enrichment update reach the open page
# through the event stream without a reload; empty-state widgets make no data
# request; out-of-bounds filters and signed-out requests are refused; zero CSP
# violations; the preset tabs render real widgets; and every widget endpoint
# answers a 10,000-item database in under 300 ms (the timings are printed).
#
# The fixture items, CVEs, actors, techniques, IOCs, sources and run records are
# written with SQL as the role that owns them in production (tt_worker; the
# user's hidden mark as tt_web), not through a feed: the card is about what the
# widgets read. The worker's own watchlist pass is the real one (it writes
# item_watch). The browser is a real Chromium driving the real Compose stack.
#
# Isolation: one unique Compose project and one free loopback port per run; the
# suite only touches containers, networks, volumes and images of its own
# project and cleans them up on exit, abort or failure. No secret is printed:
# the seeded session token and the CSRF token stay in the environment of the
# browser run, and every log shown on a failure goes through redact().
#
# Negative proofs: one image is built with the brokensrc tag; eight faults are
# switched on one at a time (TT_E2E_BREAK) and the matching check must FAIL
# each time. A full run must execute all eight (it counts them).
#
# Needs bash, Docker with Compose, Node/npm, Python 3, curl, openssl.
# TT_UI_BROWSER_DOCKER=1 uses a disposable pinned Chromium container instead of
# a native one. TT_WIDGETS_SKIP_NEG skips the negative proofs and the 10,000-item
# timing (for quick local runs; a full run never sets it).
set -uo pipefail
repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-widgets-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-widgets-e2e.XXXXXX") || exit 1
export BUILDX_CONFIG="$scratch/buildx"
export npm_config_cache="${npm_config_cache:-$scratch/npm-cache}"
export PLAYWRIGHT_BROWSERS_PATH="${PLAYWRIGHT_BROWSERS_PATH:-$scratch/browsers}"
passed=0
failed=0
neg_ran=0
neg_expected=8 # the number of expect_leak calls below; update it with the list
stack_up=0
browser_container="$project-browser"
images=("$project:local" "$project-postgres:local" "$project-smokescreen:local" "$project-broken:local")

pass() { passed=$((passed + 1)); printf 'PASS %s\n' "$1"; }
fail() { failed=$((failed + 1)); printf 'FAIL %s\n' "$1"; }
poll() {
  local n=$1
  shift
  for _ in $(seq 1 "$n"); do "$@" && return 0; sleep 1; done
  return 1
}

cat >"$scratch/compose.widgets.yaml" <<YAML
services:
  web:
    image: \${TT_UI_IMAGE:-$project:local}
    environment:
      TT_E2E_BREAK: "\${TT_E2E_BREAK:-}"
  worker:
    image: $project:local
  migrate:
    image: $project:local
  postgres:
    image: $project-postgres:local
  egress-proxy:
    image: $project-smokescreen:local
YAML
compose=(docker compose -p "$project" --project-directory "$repo_root" -f "$repo_root/compose.yaml" -f "$scratch/compose.widgets.yaml")

# give_back_scratch: web (uid 65532) creates .history with mode 0700 in the bind-mounted
# config directory; on native Linux the host user can neither enter nor remove it, so hand
# the tree back from a one-shot container of this run (before the images go).
give_back_scratch() {
  [ -n "$(docker image ls -q "$project-postgres:local" 2>/dev/null)" ] || return 0
  docker run --rm --name "$project-chown" --network none --user 0:0 --entrypoint sh \
    -v "$scratch:/scratch" -e "HUID=$(id -u)" -e "HGID=$(id -g)" \
    "$project-postgres:local" -c 'chown -R "$HUID:$HGID" /scratch && chmod -R u+rwX /scratch' >/dev/null 2>&1 || true
  docker rm -f "$project-chown" >/dev/null 2>&1 || true
}

cleanup() {
  status=$?
  trap - EXIT
  if [ "$stack_up" -eq 1 ]; then
    if "${compose[@]}" down -v --remove-orphans >"$scratch/cleanup.log" 2>&1; then pass 'cleanup isolated compose project and volumes'; else fail 'cleanup isolated compose project and volumes'; fi
  fi
  if docker container inspect "$browser_container" >/dev/null 2>&1; then
    if docker rm -fv "$browser_container" >/dev/null 2>&1; then pass 'cleanup Chromium container'; else fail 'cleanup Chromium container'; fi
  fi
  give_back_scratch
  docker image rm "${images[@]}" >/dev/null 2>&1 || true
  left=$(docker ps -a -q --filter "label=com.docker.compose.project=$project" 2>/dev/null | wc -l | tr -d ' ')
  left_nets=$(docker network ls -q --filter "label=com.docker.compose.project=$project" 2>/dev/null | wc -l | tr -d ' ')
  left_vols=$(docker volume ls -q --filter "label=com.docker.compose.project=$project" 2>/dev/null | wc -l | tr -d ' ')
  left_imgs=$(docker image ls -q "$project*" 2>/dev/null | wc -l | tr -d ' ')
  left_helper=$(docker ps -a -q --filter "name=^$project-" 2>/dev/null | wc -l | tr -d ' ')
  if [ "$left$left_nets$left_vols$left_imgs$left_helper" = 00000 ]; then pass 'no containers, networks, volumes or images of this run remain'; else fail "leftovers: containers=$left networks=$left_nets volumes=$left_vols images=$left_imgs helpers=$left_helper"; fi
  chmod -R u+rwx "$scratch" >/dev/null 2>&1
  rm -rf "$scratch"
  if [ -e "$scratch" ]; then fail 'scratch directory removed'; else pass 'scratch directory removed'; fi
  printf '%s passed, %s failed\n' "$passed" "$failed"
  if [ "$failed" -ne 0 ]; then status=1; fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for tool in docker python3 curl openssl node npm; do
  command -v "$tool" >/dev/null 2>&1 || { fail "$tool is required"; exit 1; }
done

mkdir -p "$scratch/config" "$scratch/secrets" "$scratch/certs"
# Close the allocation socket before Compose binds; no background process.
TT_PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])') || exit 1
printf 'server:\n  bind_addr: 127.0.0.1\n  hostname: localhost\n  port: %s\n' "$TT_PORT" >"$scratch/config/threattracker.yaml"
# web (uid 65532) saves the config through the UI endpoints, so the directory is
# open to it (a throwaway scratch directory; it holds references, never secrets).
chmod 0777 "$scratch/config"
chmod 0755 "$scratch/certs"
export TT_CONFIG_DIR="$scratch/config" TT_CERTS_DIR="$scratch/certs"
export TT_SECRETS_STORE="$scratch/secrets" TT_SECRETS_STAGE="$scratch/run-secrets"
export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="$repo_root/compose.yaml:$scratch/compose.widgets.yaml"
export TT_CONFIG="$scratch/config/threattracker.yaml" TT_BIND_ADDR=127.0.0.1 TT_PORT
if (umask 077 && env TT_SECRETS_PROVIDER=file "$repo_root/scripts/init.sh" >"$scratch/init.log" 2>&1); then pass 'generate isolated startup secrets'; else fail 'generate isolated startup secrets'; redact <"$scratch/init.log" | tail -n 20; exit 1; fi
chmod -R a+rwX "$scratch/config"
# The starting config has no dashboards or appearance (so presets are offered),
# one watchlist keyword the fixture uses, and three sources the source-health
# widget lists (disabled: nothing is ever fetched).
{
  cat "$scratch/config/threattracker.yaml"
  printf 'watchlist:\n  keywords: [ransomware]\n  vendors: []\n  products: []\n  cves: []\n  actors: []\n'
  printf 'sources:\n'
  for s in fx-a fx-b fx-c; do printf '  - id: %s\n    name: "Fixture %s"\n    type: feed\n    url: http://feeds.test/%s.xml\n    enabled: false\n    interval: 1h\n    trust: 3\n' "$s" "$s" "$s"; done
} >"$scratch/base.yaml"
chmod 0644 "$scratch/base.yaml"
cat "$scratch/base.yaml" >"$TT_CONFIG"
if grep -Eq '^(dashboards|appearance):' "$TT_CONFIG"; then fail 'the starting config must not set dashboards or appearance'; exit 1; fi
if (cd "$repo_root" && go run ./cmd/threattracker config validate >/dev/null 2>"$scratch/validate.log"); then pass 'the starting config is valid'; else fail 'the starting config is valid'; redact <"$scratch/validate.log" | head -n 10; exit 1; fi

stack_up=1
echo "build: image, postgres and proxy (several minutes the first time)"
if "${compose[@]}" build >"$scratch/build.log" 2>&1; then pass 'build the real image (no test tags) and the proxy'; else fail 'build the real image and the proxy'; redact <"$scratch/build.log" | tail -n 40; exit 1; fi
if "$repo_root/scripts/unlock.sh" >"$scratch/unlock.log" 2>&1; then pass 'start and unlock the stack'; else fail 'start and unlock the stack'; redact <"$scratch/unlock.log" | tail -n 40; "${compose[@]}" logs --no-color --tail=40 2>&1 | redact; exit 1; fi
cid() { "${compose[@]}" ps -aq "$1" 2>/dev/null | head -n 1; }
health_of() { docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$1" 2>/dev/null; }
all_healthy() { for s in web worker postgres egress-proxy; do [ "$(health_of "$(cid "$s")")" = healthy ] || return 1; done; }
if poll 90 all_healthy; then pass 'web, worker, egress-proxy and postgres healthy'; else fail 'web, worker, egress-proxy and postgres healthy'; "${compose[@]}" ps; exit 1; fi
postgres_id=$(cid postgres)
sql() { docker exec -i --user postgres "$postgres_id" psql -X -q -A -t -w -v ON_ERROR_STOP=1 -U postgres -d threattracker -c "$1" 2>&1 | tr -d '\r'; }
# wsql SQL: the same statements as the worker's database role, so a grant that is
# missing shows as a permission error.
wsql() { sql "SET ROLE tt_worker; $1"; }

# ── An authenticated session for the browser ──────────────────────────────
# The sign-in flows have their own suite (auth-e2e). Here a signed-in user and
# session are seeded straight into the database; the browser carries the cookie.
TT_UI_SESSION=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
sql "INSERT INTO tt.users (username, auth_mode) VALUES ('e2e', 'passkey-only');
INSERT INTO tt.webauthn_credentials (user_id, credential_id, public_key) SELECT id, '\\x0102030405', '\\x00' FROM tt.users WHERE username='e2e';
INSERT INTO tt.sessions (id_hash, user_id, expires_at, reauth_at) SELECT sha256(convert_to('$TT_UI_SESSION', 'UTF8')), id, now() + interval '3 hours', now() FROM tt.users WHERE username='e2e'" >/dev/null
export TT_UI_SESSION
# web decided at start-up that no account exists (first-run setup); restart it (and
# unlock again, a restarted web is locked) so it sees the seeded account.
if ! { "${compose[@]}" restart web && "$repo_root/scripts/unlock.sh"; } >"$scratch/restart.log" 2>&1; then fail 'restart web to see the seeded account'; redact <"$scratch/restart.log" | tail -n 20; exit 1; fi
poll 60 all_healthy || { fail 'web healthy after the restart'; exit 1; }
export TT_UI_URL="https://localhost:$TT_PORT" TT_UI_CONFIG="$TT_CONFIG" TT_UI_POSTGRES="$postgres_id"
check_session() { [ -n "$(curl -sk --noproxy '*' --max-time 10 -H "Cookie: __Host-tt_session=$TT_UI_SESSION" "$TT_UI_URL/api/session" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("csrf","") if d.get("authenticated") else "")')" ]; }
if check_session; then pass 'a seeded signed-in session is accepted by web'; else fail 'a seeded signed-in session is accepted by web'; exit 1; fi

# ── Fixture ───────────────────────────────────────────────────────────────
# Times are hours ago, kept well away from the 24 h, 48 h and 7 d edges so the
# run's own duration cannot move an item across one. 18 items:
#   last 24 h (8 visible + 1 hidden): a1..a8 and hid; 24-48 h: p1, p2 (and p3, p4
#   at 40 h and 44 h); 2-7 d: d1..d4; older: o1 (8 d).
# See web/e2e/widgets-checks.ts for the numbers the fixture is designed to give.
seed_fixture() {
  wsql "BEGIN;
INSERT INTO tt.cves (cve_id, cvss_v3, epss, epss_percentile, kev, kev_added_at) VALUES
  ('CVE-2031-1001', 9.8, 0.9, 0.99, true,  date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' + interval '1 second'),
  ('CVE-2031-1002', 7.5, 0.5, 0.80, false, NULL),
  ('CVE-2031-1003', 5.5, 0.1, 0.40, false, NULL),
  ('CVE-2031-1004', 2.0, NULL, NULL, false, NULL),
  ('CVE-2031-1005', 8.2, 0.7, 0.90, true,  now() - interval '3 days'),
  ('CVE-2031-1006', 6.1, NULL, NULL, false, NULL),
  ('CVE-2031-1007', 9.0, 0.3, 0.60, true,  now() - interval '20 days');
INSERT INTO tt.actors (canonical_name, kind) VALUES ('APT-FX1', 'group'), ('APT-FX2', 'group');
WITH fx(label, src, h, title) AS (VALUES
  ('a1', 'fx-a', 2,   'Ransomware gang hits hospital network'),
  ('a2', 'fx-a', 3,   'Router firmware flaw under attack'),
  ('hid','fx-a', 4,   'Hidden item for the e2e user'),
  ('a3', 'fx-b', 5,   'Router firmware flaw under attack, vendor advisory'),
  ('a4', 'fx-b', 7,   'Phishing kit sells on underground forum'),
  ('a5', 'fx-c', 9,   'Backup software bug disclosed'),
  ('a6', 'fx-c', 11,  'Library update notes'),
  ('a8', 'fx-b', 13,  'New ransomware strain observed'),
  ('a7', 'fx-a', 20,  'Weekly newsletter roundup'),
  ('p1', 'fx-a', 26,  'Archive story one'),
  ('p2', 'fx-b', 30,  'Archive story two'),
  ('p3', 'fx-c', 40,  'Archive story three'),
  ('p4', 'fx-a', 44,  'Archive story four'),
  ('d1', 'fx-a', 60,  'Ransomware leak site update'),
  ('d2', 'fx-b', 100, 'Kernel privilege escalation exploited'),
  ('d3', 'fx-c', 130, 'Mobile app permission abuse'),
  ('d4', 'fx-a', 160, 'Cloud storage misconfiguration leak'),
  ('o1', 'fx-a', 200, 'Old advisory from last week'))
INSERT INTO tt.items (source_id, canonical_url, url_hash, content_hash, title, title_norm, published_at, fetched_at, extracted_version)
  SELECT src, 'http://fx/' || label, sha256(convert_to('u' || label, 'UTF8')), sha256(convert_to('c' || label, 'UTF8')), title, lower(title),
         now() - h * interval '1 hour', now() - h * interval '1 hour', 1 FROM fx;
INSERT INTO tt.item_cves (item_id, item_fetched_at, cve_id)
  SELECT i.id, i.fetched_at, c.id FROM (VALUES ('a1','CVE-2031-1001'), ('d1','CVE-2031-1001'), ('a2','CVE-2031-1002'), ('a3','CVE-2031-1002'), ('a5','CVE-2031-1003'),
      ('a6','CVE-2031-1004'), ('d2','CVE-2031-1005'), ('d4','CVE-2031-1006')) l(label, cve)
    JOIN tt.items i ON i.canonical_url = 'http://fx/' || l.label JOIN tt.cves c ON c.cve_id = l.cve;
INSERT INTO tt.item_actors (item_id, item_fetched_at, actor_id)
  SELECT i.id, i.fetched_at, a.id FROM (VALUES ('a4','APT-FX1'), ('a8','APT-FX1'), ('d1','APT-FX2')) l(label, actor)
    JOIN tt.items i ON i.canonical_url = 'http://fx/' || l.label JOIN tt.actors a ON a.canonical_name = l.actor;
INSERT INTO tt.item_techniques (item_id, item_fetched_at, technique_id)
  SELECT i.id, i.fetched_at, l.t FROM (VALUES ('a4','T1566'), ('a8','T1566'), ('a8','T1486'), ('d3','T1059')) l(label, t)
    JOIN tt.items i ON i.canonical_url = 'http://fx/' || l.label;
INSERT INTO tt.iocs (type, value_norm) VALUES ('ipv4', '203.0.113.9'), ('ipv4', '198.51.100.7'), ('domain', 'evil.example.net'), ('domain', 'phish.example.org'),
  ('url', 'http://evil.example.net/payload.exe'), ('sha256', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'), ('email', 'boss@phish.example.org');
INSERT INTO tt.item_iocs (item_id, item_fetched_at, ioc_id, source)
  SELECT i.id, i.fetched_at, x.id, 'regex' FROM (VALUES ('a1','203.0.113.9'), ('a1','evil.example.net'), ('a1','http://evil.example.net/payload.exe'),
      ('a1','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'), ('a4','phish.example.org'), ('a4','boss@phish.example.org'),
      ('a8','198.51.100.7'), ('a8','203.0.113.9')) l(label, v)
    JOIN tt.items i ON i.canonical_url = 'http://fx/' || l.label JOIN tt.iocs x ON x.value_norm = l.v;
INSERT INTO tt.item_sources (item_id, item_fetched_at, source_id, matched_by)
  SELECT i.id, i.fetched_at, l.src, 'url' FROM (VALUES ('a2','fx-b'), ('a2','fx-c'), ('a1','fx-b')) l(label, src)
    JOIN tt.items i ON i.canonical_url = 'http://fx/' || l.label;
INSERT INTO tt.source_state (source_id, health, consecutive_failures, next_run_at, last_success_at) VALUES
  ('fx-a', 'healthy', 0, now() + interval '50 minutes', now() - interval '10 minutes'),
  ('fx-b', 'unhealthy', 3, now() + interval '5 minutes', now() - interval '2 days')
  ON CONFLICT (source_id) DO UPDATE SET health = EXCLUDED.health, consecutive_failures = EXCLUDED.consecutive_failures, next_run_at = EXCLUDED.next_run_at, last_success_at = EXCLUDED.last_success_at;
INSERT INTO tt.source_runs (source_id, started_at, finished_at, status, error) VALUES
  ('fx-a', now() - interval '10 minutes', now() - interval '10 minutes', 'ok', NULL),
  ('fx-b', now() - interval '3 hours', now() - interval '3 hours', 'error', 'timeout'),
  ('fx-b', now() - interval '1 hour', now() - interval '1 hour', 'rate_limited', 'too many requests'),
  ('fx-b', now() - interval '30 hours', now() - interval '30 hours', 'error', 'older than a day');
COMMIT;" >"$scratch/seed.log"
  sql "SET ROLE tt_web; INSERT INTO tt.item_marks (user_id, item_id, item_fetched_at, hidden) SELECT u.id, i.id, i.fetched_at, true FROM tt.users u, tt.items i WHERE u.username='e2e' AND i.canonical_url='http://fx/hid'" >>"$scratch/seed.log"
}
if seed_fixture && [ "$(sql 'SELECT count(*) FROM tt.items')" = 18 ]; then pass 'seed the fixture: 18 items with CVEs, actors, techniques, IOCs, sources and run records'; else fail 'seed the fixture'; redact <"$scratch/seed.log" | tail -n 10; exit 1; fi
# The worker's own watchlist pass writes item_watch: wait until it has looked at every item.
watch_done() {
  [ "$(sql 'SELECT count(*) FROM tt.grouping_state')" = 1 ] &&
    [ "$(sql "SELECT count(*) FROM tt.items i, tt.grouping_state s WHERE i.watch_epoch < s.watch_epoch AND i.extracted_version >= s.extract_version")" = 0 ] &&
    [ "$(sql 'SELECT count(DISTINCT item_id) FROM tt.item_watch')" = 3 ]
}
if poll 150 watch_done; then pass 'the worker evaluated the watchlist: three fixture items are hits (item_watch)'; else fail 'the worker evaluated the watchlist'; sql 'SELECT count(*) FROM tt.item_watch'; exit 1; fi

# ── Browser ───────────────────────────────────────────────────────────────
if (cd "$repo_root/web" && npm ci) >"$scratch/playwright-install.log" 2>&1; then pass 'install pinned Playwright'; else fail 'install pinned Playwright'; exit 1; fi
if [ "${TT_UI_BROWSER_DOCKER:-0}" = 1 ]; then
  browser_image='mcr.microsoft.com/playwright:v1.66.0-noble@sha256:34fd38488e4367bb217f88795119f8f07eb2822ee8684d7f24d3430945319bbe'
  if ! docker run -d --name "$browser_container" -p 127.0.0.1::3000 --shm-size=1g \
    -v "$repo_root/web/node_modules:/deps/node_modules:ro" "$browser_image" \
    node /deps/node_modules/playwright/cli.js run-server --host 0.0.0.0 --port 3000 >"$scratch/browser-container.log" 2>&1; then fail 'start pinned Docker Chromium'; exit 1; fi
  browser_port=$(docker port "$browser_container" 3000/tcp)
  export TT_PLAYWRIGHT_WS="ws://127.0.0.1:${browser_port##*:}/"
  ready=0
  for _ in $(seq 1 30); do
    if docker logs "$browser_container" 2>/dev/null | grep 'Listening on' >/dev/null; then ready=1; break; fi
    sleep 1
  done
  if [ "$ready" -eq 1 ]; then pass 'pinned Docker Chromium ready'; else fail 'pinned Docker Chromium ready'; exit 1; fi
else
  if (cd "$repo_root/web" && npx playwright install chromium --only-shell) >"$scratch/chromium-install.log" 2>&1; then pass 'pinned native Chromium ready'; else fail 'pinned native Chromium ready'; tail -n 5 "$scratch/chromium-install.log"; exit 1; fi
fi

# run_spec SPEC LOG: runs one Playwright spec; output lines PASS/FAIL/LEAK are kept in LOG.
run_spec() {
  (cd "$repo_root/web" && TT_WIDGETS_SPEC="$1" npx playwright test --config e2e/widgets.config.ts) >"$2" 2>&1
}

if run_spec widgets.spec.ts "$scratch/widgets.log"; then browser_status=0; else browser_status=1; fi
while IFS= read -r line; do
  case "$line" in
    PASS\ *) pass "${line#PASS }" ;;
    FAIL\ *) fail "${line#FAIL }" ;;
    "     "*) printf '%s\n' "$line" | redact ;;
  esac
done <"$scratch/widgets.log"
if [ "$browser_status" -ne 0 ] && ! grep -q '^FAIL ' "$scratch/widgets.log"; then fail 'browser proof runner'; redact <"$scratch/widgets.log" | tail -n 30; fi
if (cd "$repo_root" && go run ./cmd/threattracker config validate >/dev/null 2>"$scratch/validate.log"); then pass 'the config file written by the UI still validates'; else fail 'the config file written by the UI still validates'; redact <"$scratch/validate.log" | head -n 10; fi

# The web role stays read-only on everything the widgets read.
writes=$(sql "SELECT count(*) FROM information_schema.role_table_grants WHERE grantee = 'tt_web' AND privilege_type IN ('INSERT', 'UPDATE', 'DELETE', 'TRUNCATE')
  AND table_schema = 'tt' AND table_name IN ('items', 'cves', 'item_cves', 'actors', 'item_actors', 'item_techniques', 'iocs', 'item_iocs', 'item_watch', 'item_sources', 'source_state', 'source_runs', 'grouping_state')")
if [ "$writes" = 0 ] && [ -n "$(sql "SELECT 1 FROM tt.items LIMIT 1")" ]; then pass 'the web role has no write grant on any table the widgets read'; else fail "the web role has $writes write grants on widget tables"; fi
denied=$(sql "SET ROLE tt_web; INSERT INTO tt.items (source_id, url_hash, content_hash, title, title_norm) VALUES ('x', 'x', 'x', 'x', 'x')")
if [[ $denied == *'permission denied'* ]]; then pass 'the web role cannot insert an item (permission denied)'; else fail 'the web role cannot insert an item'; fi

if [ -n "${TT_WIDGETS_SKIP_NEG:-}" ]; then echo "negative proofs and the 10,000-item timing skipped (TT_WIDGETS_SKIP_NEG is set; a full run never sets it)"; exit "$([ "$failed" -eq 0 ] && echo 0 || echo 1)"; fi

# ── Negative proofs: the same checks against deliberately broken builds ───
# The positive run ends by closing its browser; each negative run gets a fresh
# session for the same seeded account.
new_session() {
  TT_UI_SESSION=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
  export TT_UI_SESSION
  sql "INSERT INTO tt.sessions (id_hash, user_id, expires_at, reauth_at) SELECT sha256(convert_to('$TT_UI_SESSION', 'UTF8')), id, now() + interval '3 hours', now() FROM tt.users WHERE username='e2e'" >/dev/null
}
swap_break() {
  export TT_UI_IMAGE="$project-broken:local" TT_E2E_BREAK="$1"
  if ! { "${compose[@]}" up -d --no-deps --force-recreate web && "$repo_root/scripts/unlock.sh"; } >"$scratch/swap.log" 2>&1; then
    fail "start the broken build ($1)"; redact <"$scratch/swap.log" | tail -n 20; return 1
  fi
  if ! poll 60 bash -c '[ "$(docker inspect -f "{{.State.Health.Status}}" "$0" 2>/dev/null)" = healthy ]' "$(cid web)"; then fail "the broken build ($1) did not become healthy"; return 1; fi
  if ! poll 20 check_session; then fail "the broken build ($1) rejected the seeded session"; return 1; fi
}
# expect_leak FAULT LABEL: the neg spec prints LEAK when its check failed on the broken build.
expect_leak() {
  neg_ran=$((neg_ran + 1))
  new_session
  if ! swap_break "$1"; then return; fi
  if TT_WIDGETS_NEG="$1" run_spec widgets-neg.spec.ts "$scratch/neg-$1.log" && grep -q '^LEAK ' "$scratch/neg-$1.log"; then
    pass "negative: $2"
  else
    fail "negative: $2 (the broken build was not caught)"; redact <"$scratch/neg-$1.log" | tail -n 8
  fi
}
echo "negative: building the deliberately broken image"
if docker build -q --build-arg GO_TAGS=brokensrc -t "$project-broken:local" "$repo_root" >"$scratch/nb.log" 2>&1; then pass 'build the deliberately broken image'; else fail 'build the deliberately broken image'; redact <"$scratch/nb.log" | tail -n 20; exit 1; fi
expect_leak wgt-nosource 'with the sources filter ignored a source-filtered count equals the unfiltered one'
expect_leak wgt-nosev 'with the severity filter ignored a severity-filtered count equals the unfiltered one'
expect_leak wgt-nokev 'with KEV only ignored every item is counted'
expect_leak wgt-countprev 'with the previous period one period too far back the change figure is wrong'
expect_leak wgt-nomode 'with the grouping override ignored all widgets group alike'
expect_leak wgt-nobar 'with the bar range ignored a clicked bar lists the whole window'
expect_leak wgt-nodefang 'with defanging removed an indicator shows as a live URL'
expect_leak wgt-noitems 'without the "items" event a stored item never reaches the open page'
printf 'negative proofs executed: %s (expected %s)\n' "$neg_ran" "$neg_expected"
if [ "$neg_ran" -eq "$neg_expected" ]; then pass "every negative proof ran ($neg_ran of $neg_expected)"; else fail "negative proofs executed: $neg_ran, expected $neg_expected"; fi

# ── Timing: every widget endpoint over 10,000 items ───────────────────────
# Back to the real build, then 10,000 more items spread over 7 days with CVEs
# (some in KEV), actors, techniques, IOCs and extra sources. The rows carry the
# worker's current epochs so its engine leaves them alone.
unset TT_E2E_BREAK TT_UI_IMAGE
if ! { "${compose[@]}" up -d --no-deps --force-recreate web && "$repo_root/scripts/unlock.sh"; } >"$scratch/swap.log" 2>&1; then fail 'restart the real build'; exit 1; fi
poll 60 all_healthy || { fail 'web healthy on the real build'; exit 1; }
new_session
poll 20 check_session || { fail 'the real build accepts the seeded session'; exit 1; }
epochs=$(sql 'SELECT grouping_epoch || chr(32) || watch_epoch FROM tt.grouping_state')
read -r g_epoch w_epoch <<<"$epochs"
if wsql "BEGIN;
  INSERT INTO tt.cves (cve_id, cvss_v3, epss, kev, kev_added_at) SELECT 'CVE-2032-' || lpad(g::text, 5, '0'), (g % 100) / 10.0, (g % 1000) / 1000.0, g % 25 = 0, CASE WHEN g % 25 = 0 THEN now() - (g % 6) * interval '1 day' END FROM generate_series(1, 500) g;
  INSERT INTO tt.actors (canonical_name, kind) SELECT 'BULK-ACTOR-' || g, 'group' FROM generate_series(1, 50) g;
  INSERT INTO tt.items (source_id, canonical_url, url_hash, content_hash, title, title_norm, published_at, fetched_at, extracted_version, grouping_epoch, watch_epoch)
    SELECT 'fx-bulk-' || (g % 7), 'http://fx/bulk' || g, sha256(convert_to('bu' || g, 'UTF8')), sha256(convert_to('bc' || g, 'UTF8')),
           'bulk advisory ' || md5(g::text) || md5((g * 7)::text), lower('bulk advisory ' || md5(g::text) || md5((g * 7)::text)),
           now() - g * interval '60 seconds', now() - g * interval '60 seconds', 1, $g_epoch, $w_epoch
      FROM generate_series(1, 10000) g;
  INSERT INTO tt.item_cves (item_id, item_fetched_at, cve_id)
    SELECT i.id, i.fetched_at, c.id FROM tt.items i JOIN tt.cves c ON c.cve_id = 'CVE-2032-' || lpad(((substring(i.canonical_url from 'bulk([0-9]+)')::int % 500) + 1)::text, 5, '0')
     WHERE i.canonical_url LIKE 'http://fx/bulk%' AND substring(i.canonical_url from 'bulk([0-9]+)')::int % 3 = 0;
  INSERT INTO tt.item_actors (item_id, item_fetched_at, actor_id)
    SELECT i.id, i.fetched_at, a.id FROM tt.items i JOIN tt.actors a ON a.canonical_name = 'BULK-ACTOR-' || ((substring(i.canonical_url from 'bulk([0-9]+)')::int % 50) + 1)
     WHERE i.canonical_url LIKE 'http://fx/bulk%' AND substring(i.canonical_url from 'bulk([0-9]+)')::int % 5 = 0;
  INSERT INTO tt.item_techniques (item_id, item_fetched_at, technique_id)
    SELECT i.id, i.fetched_at, 'T' || (1000 + substring(i.canonical_url from 'bulk([0-9]+)')::int % 40) FROM tt.items i
     WHERE i.canonical_url LIKE 'http://fx/bulk%' AND substring(i.canonical_url from 'bulk([0-9]+)')::int % 4 = 0;
  INSERT INTO tt.iocs (type, value_norm) SELECT 'ipv4', '192.0.2.' || g FROM generate_series(1, 2000) g;
  INSERT INTO tt.item_iocs (item_id, item_fetched_at, ioc_id, source)
    SELECT i.id, i.fetched_at, x.id, 'regex' FROM tt.items i JOIN tt.iocs x ON x.value_norm = '192.0.2.' || (substring(i.canonical_url from 'bulk([0-9]+)')::int % 2000 + 1)
     WHERE i.canonical_url LIKE 'http://fx/bulk%' AND substring(i.canonical_url from 'bulk([0-9]+)')::int % 3 = 1;
  INSERT INTO tt.item_sources (item_id, item_fetched_at, source_id, matched_by)
    SELECT i.id, i.fetched_at, 'fx-bulk-x', 'url' FROM tt.items i WHERE i.canonical_url LIKE 'http://fx/bulk%' AND substring(i.canonical_url from 'bulk([0-9]+)')::int % 6 = 0;
  INSERT INTO tt.item_watch (item_id, item_fetched_at, reason)
    SELECT i.id, i.fetched_at, 'keyword:ransomware' FROM tt.items i WHERE i.canonical_url LIKE 'http://fx/bulk%' AND substring(i.canonical_url from 'bulk([0-9]+)')::int % 50 = 0;
  COMMIT;" >"$scratch/bulk.log" 2>&1 && [ "$(sql "SELECT count(*) FROM tt.items WHERE canonical_url LIKE 'http://fx/bulk%'")" = 10000 ]; then
  pass 'seed 10,000 more items over 7 days with CVEs, actors, techniques, IOCs and sources'
else
  fail 'seed 10,000 more items'; redact <"$scratch/bulk.log" | tail -n 10
fi
sql 'ANALYZE tt.items; ANALYZE tt.item_cves; ANALYZE tt.cves; ANALYZE tt.item_actors; ANALYZE tt.item_techniques; ANALYZE tt.item_iocs; ANALYZE tt.item_sources; ANALYZE tt.item_watch' >/dev/null
timing() { # LABEL PATH: the slowest of 5 requests, in ms; the answer must be 200 and under 300 ms
  local worst=0 ms
  # One untimed warm-up request first: the first read of an endpoint can pay
  # one-off costs (plan caching, cold pages) that a busy shared runner turns
  # into a single outlier (cve-tracker: 302 ms once, every other run ~10 ms).
  curl -sk --noproxy '*' --max-time 20 -o /dev/null -H "Cookie: __Host-tt_session=$TT_UI_SESSION" "$TT_UI_URL/api/widgets/$2" || true
  for _ in 1 2 3 4 5; do
    ms=$(curl -sk --noproxy '*' --max-time 20 -o "$scratch/api.out" -w '%{http_code} %{time_total}' -H "Cookie: __Host-tt_session=$TT_UI_SESSION" "$TT_UI_URL/api/widgets/$2" | python3 -c 'import sys; c, t = sys.stdin.read().split(); print(int(float(t) * 1000) if c == "200" else 99999)')
    [ "$ms" -gt "$worst" ] && worst=$ms
  done
  printf 'timing %-34s slowest of 5 = %s ms\n' "$1" "$worst"
  [ "$worst" -lt 300 ]
}
kev_cves='cves=CVE-2032-00025&cves=CVE-2032-00050&cves=CVE-2032-00075'
timings_ok=1
timing 'emerging 7d cve+title' 'emerging?window=7d&mode=cve%2Btitle' || timings_ok=0
timing 'emerging 7d actor' 'emerging?window=7d&mode=actor' || timings_ok=0
timing 'emerging 24h none' 'emerging?window=24h&mode=none' || timings_ok=0
timing 'top-list cvss' 'top-list?window=7d&rank_by=cvss&limit=10' || timings_ok=0
timing 'top-list epss' 'top-list?window=7d&rank_by=epss&limit=10' || timings_ok=0
timing 'top-list source_count' 'top-list?window=7d&rank_by=source_count&limit=10' || timings_ok=0
timing 'top-list ioc_count' 'top-list?window=7d&rank_by=ioc_count&limit=10' || timings_ok=0
timing 'top-list newest' 'top-list?window=7d&rank_by=newest&limit=10' || timings_ok=0
timing 'count 7d' 'count?window=7d' || timings_ok=0
timing 'count 7d expanded' 'count?window=7d&expand=true' || timings_ok=0
timing 'timeline 7d hour by severity' 'timeline?window=7d&bucket=hour&stack_by=severity' || timings_ok=0
timing 'timeline 7d day by source' 'timeline?window=7d&bucket=day&stack_by=source' || timings_ok=0
timing 'severity 7d' 'severity?window=7d' || timings_ok=0
timing 'kev 7d' 'kev?window=7d' || timings_ok=0
timing 'watchlist 7d' 'watchlist?window=7d' || timings_ok=0
timing 'cve-tracker' "cve-tracker?$kev_cves" || timings_ok=0
timing 'actors 7d' 'actors?window=7d' || timings_ok=0
timing 'techniques 7d' 'techniques?window=7d' || timings_ok=0
timing 'ioc-summary 7d' 'ioc-summary?window=7d' || timings_ok=0
timing 'source-health' 'source-health' || timings_ok=0
timing 'items 7d' 'items?window=7d' || timings_ok=0
timing 'count 7d, severity+keywords+sources' 'count?window=7d&severity=high&severity=critical&keywords=advisory&sources=fx-bulk-1&sources=fx-bulk-2' || timings_ok=0
timing 'count 30d, kev only' 'count?window=30d&kev_only=true' || timings_ok=0
if [ "$timings_ok" -eq 1 ]; then
  pass 'every widget endpoint answers a database of 10,000+ items in under 300 ms (slowest of 5, printed above)'
else
  fail 'every widget endpoint answers a database of 10,000+ items in under 300 ms (see the timings above)'
fi

# Widget reads are passive (X-TT-Passive): they refresh on their own when new
# items arrive, so they must not count as user activity, or an unattended
# dashboard would never reach the idle sign-out. A passive read leaves the
# session's last-seen time alone; an ordinary request moves it (the control).
session_age() { sql "SELECT extract(epoch FROM now() - last_seen_at)::int FROM tt.sessions WHERE id_hash = sha256(convert_to('$TT_UI_SESSION', 'UTF8'))"; }
get_code() { curl -sk --noproxy '*' --max-time 20 -o /dev/null -w '%{http_code}' -H "Cookie: __Host-tt_session=$TT_UI_SESSION" "$@"; }
chk_passive() {
  sql "UPDATE tt.sessions SET last_seen_at = now() - interval '10 minutes' WHERE id_hash = sha256(convert_to('$TT_UI_SESSION', 'UTF8'))" >/dev/null
  local c1 a1 c2 a2
  c1=$(get_code -H 'X-TT-Passive: 1' "$TT_UI_URL/api/widgets/severity?window=7d")
  a1=$(session_age)
  c2=$(get_code "$TT_UI_URL/api/dashboards")
  a2=$(session_age)
  last="passive read $c1, age after it ${a1}s; ordinary read $c2, age after it ${a2}s"
  [ "$c1" = 200 ] && [ "$a1" -ge 590 ] && [ "$c2" = 200 ] && [ "$a2" -lt 60 ]
}
if chk_passive; then pass 'a passive widget read does not count as activity (last-seen unchanged); an ordinary request does'; else fail 'a passive widget read does not count as activity'; printf '     %s\n' "$last"; fi

[ "$failed" -eq 0 ]
