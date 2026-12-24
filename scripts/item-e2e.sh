#!/usr/bin/env bash
# End-to-end proof for the item detail card (design §8.4, §6.2, §4.4, §4.5): the
# item API (detail, marks, CSV and STIX export), the drawer and the full page in
# a real browser, against the real Compose stack.
#
# Fixture items are written directly with SQL as the role that owns them in
# production (tt_worker; users, sessions and marks as tt_web), not through a
# feed: the card is about showing stored items. The worker keeps running and its
# own passes are the real ones; the fixture items carry the current extraction,
# grouping and watchlist epochs, so those passes leave them as written.
#
# Isolation: one unique Compose project and one free loopback port per run; the
# suite only ever touches containers, networks, volumes and images of its own
# project, and cleans them up on exit, abort or failure. No secret is printed:
# the seeded session tokens and the CSRF token stay in the environment of the
# browser run, and logs shown on a failure go through redact().
#
# STIX: every exported bundle is checked by the stix2-validator package
# (scripts/item-stix-requirements.txt, pinned) in a throwaway python container of
# this run, which needs the network for the package install only. The same
# validator must reject a bundle with a broken pattern.
#
# Negative proofs: one image is built with the brokensrc Go tag and the front end
# built with VITE_TT_BREAK=1; ten faults are switched on one at a time (a server
# fault with TT_E2E_BREAK, a front-end fault with localStorage in the browser)
# and the matching check must FAIL each time. A full run must execute all ten.
#
# Needs bash, Docker with Compose, Node/npm, Python 3, curl, openssl.
# TT_UI_BROWSER_DOCKER=1 uses a disposable pinned Chromium container instead of a
# native one.
set -uo pipefail
repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-item-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-item-e2e.XXXXXX") || exit 1
export BUILDX_CONFIG="$scratch/buildx"
export npm_config_cache="${npm_config_cache:-$scratch/npm-cache}"
export PLAYWRIGHT_BROWSERS_PATH="${PLAYWRIGHT_BROWSERS_PATH:-$scratch/browsers}"
passed=0
failed=0
neg_ran=0
neg_expected=10 # the number of expect_leak calls below; update it with the list
stack_up=0
browser_container="$project-browser"
stix_container="$project-stix"
# Pinned by digest: the validator runs in this image. Refresh with
#   docker buildx imagetools inspect python:3.13-slim
stix_image='python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534'
images=("$project:local" "$project-postgres:local" "$project-smokescreen:local" "$project-broken:local")

pass() { passed=$((passed + 1)); printf 'PASS %s\n' "$1"; }
fail() { failed=$((failed + 1)); printf 'FAIL %s\n' "$1"; }
poll() {
  local n=$1
  shift
  for _ in $(seq 1 "$n"); do "$@" && return 0; sleep 1; done
  return 1
}

cat >"$scratch/compose.item.yaml" <<YAML
services:
  web:
    image: \${TT_ITEM_IMAGE:-$project:local}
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
compose=(docker compose -p "$project" --project-directory "$repo_root" -f "$repo_root/compose.yaml" -f "$scratch/compose.item.yaml")

# give_back_scratch: web (uid 65532) writes into the bind-mounted config
# directory; on native Linux the host user could then not remove it, so hand the
# tree back from a one-shot container of this run (before the images go).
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
  for c in "$browser_container" "$stix_container"; do
    if docker container inspect "$c" >/dev/null 2>&1; then
      if docker rm -fv "$c" >/dev/null 2>&1; then pass "cleanup helper container $c"; else fail "cleanup helper container $c"; fi
    fi
  done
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

mkdir -p "$scratch/config" "$scratch/secrets" "$scratch/certs" "$scratch/out/invalid"
# Close the allocation socket before Compose binds; no background process.
TT_PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])') || exit 1
printf 'server:\n  bind_addr: 127.0.0.1\n  hostname: localhost\n  port: %s\n' "$TT_PORT" >"$scratch/config/threattracker.yaml"
chmod 0777 "$scratch/config"
chmod 0755 "$scratch/certs"
export TT_CONFIG_DIR="$scratch/config" TT_CERTS_DIR="$scratch/certs"
export TT_SECRETS_STORE="$scratch/secrets" TT_SECRETS_STAGE="$scratch/run-secrets"
export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="$repo_root/compose.yaml:$scratch/compose.item.yaml"
export TT_CONFIG="$scratch/config/threattracker.yaml" TT_BIND_ADDR=127.0.0.1 TT_PORT
if (umask 077 && env TT_SECRETS_PROVIDER=file "$repo_root/scripts/init.sh" >"$scratch/init.log" 2>&1); then pass 'generate isolated startup secrets'; else fail 'generate isolated startup secrets'; redact <"$scratch/init.log" | tail -n 20; exit 1; fi
chmod -R a+rwX "$scratch/config"
if grep -Eq '^(sources|watchlist):' "$TT_CONFIG"; then fail 'the base config must not set sources or watchlist (the suite appends them)'; exit 1; fi
# Two disabled sources (names and trust are what the item answer shows) and a
# watchlist keyword; nothing is ever polled.
cat >>"$TT_CONFIG" <<'YAML'
sources:
  - id: fx-a
    name: Fixture Feed A
    type: feed
    url: https://fx-a.example/feed.xml
    enabled: false
    interval: 6h
    trust: 4
  - id: fx-b
    name: Fixture Feed B
    type: feed
    url: https://fx-b.example/feed.xml
    enabled: false
    interval: 6h
    trust: 2
watchlist:
  keywords: [ransomware]
llm:
  acknowledged_data_egress: true
  providers:
    anthropic:
      enabled: true
      api_key: file:///run/secrets/llm_anthropic_key
      model: item-e2e-fixture
      monthly_token_budget: 1
  features:
    summaries: {enabled: true, provider: anthropic, groups: all, min_sources: 2, daily_cap: 0}
YAML
# Item M carries a seeded LLM summary, and LLM output is shown only while its
# feature is on (design §8.4), so summaries are on. The provider can never be
# called: a 1-token monthly budget and a daily cap of 0 each stop the worker
# before it sends. The key file is a fixture, not a credential.
printf '%s' 'item-e2e-fixture-not-a-key' >"$scratch/secrets/llm_anthropic_key"
chmod 0600 "$scratch/secrets/llm_anthropic_key"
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
sqlfile() { docker exec -i --user postgres "$postgres_id" psql -X -q -w -v ON_ERROR_STOP=1 -U postgres -d threattracker 2>&1 | tr -d '\r'; }

# ── Two signed-in users for the browser ───────────────────────────────────
# The sign-in flows have their own suite (auth-e2e). Here two users and their
# sessions are seeded straight into the database as tt_web.
rand_token() { openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n'; }
TT_UI_SESSION=$(rand_token)
TT_ITEM_SESSION2=$(rand_token)
seed_user() { # NAME SESSION
  local out
  out=$(sql "SET ROLE tt_web; INSERT INTO tt.users (username, auth_mode) VALUES ('$1', 'passkey-only');
INSERT INTO tt.webauthn_credentials (user_id, credential_id, public_key) SELECT id, sha256(convert_to('$1', 'UTF8')), '\\x00' FROM tt.users WHERE username='$1';
INSERT INTO tt.sessions (id_hash, user_id, expires_at, reauth_at) SELECT sha256(convert_to('$2', 'UTF8')), id, now() + interval '3 hours', now() FROM tt.users WHERE username='$1'")
  if [ -n "$out" ]; then fail "seed user $1"; printf '%s\n' "$out" | redact | head -n 5; exit 1; fi
}
seed_user e2e "$TT_UI_SESSION"
seed_user e2e-other "$TT_ITEM_SESSION2"
export TT_UI_SESSION TT_ITEM_SESSION2
# web decided at start-up that no account exists (first-run setup); restart it (and
# unlock again, a restarted web is locked) so it sees the seeded accounts.
if ! { "${compose[@]}" restart web && "$repo_root/scripts/unlock.sh"; } >"$scratch/restart.log" 2>&1; then fail 'restart web to see the seeded accounts'; redact <"$scratch/restart.log" | tail -n 20; exit 1; fi
poll 60 all_healthy || { fail 'web healthy after the restart'; exit 1; }
export TT_UI_URL="https://localhost:$TT_PORT" TT_UI_CONFIG="$TT_CONFIG" TT_UI_POSTGRES="$postgres_id" TT_ITEM_OUT="$scratch/out"
check_session() { [ -n "$(curl -sk --noproxy '*' --max-time 10 -H "Cookie: __Host-tt_session=$TT_UI_SESSION" "$TT_UI_URL/api/session" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("csrf","") if d.get("authenticated") else "")')" ]; }
if check_session; then pass 'a seeded signed-in session is accepted by web'; else fail 'a seeded signed-in session is accepted by web'; exit 1; fi

# ── Fixtures ──────────────────────────────────────────────────────────────
# Items: M (rich: all eleven IOC groups, two CVEs, actors, techniques, an LLM
# summary, a hostile summary, a watchlist reason), B (shares a CVE with M; one
# IP and two domains), E (title-cluster mate of M), F (shares an actor with M),
# C (no indicators), D (120 domains: the list cap), J (a javascript: link), N
# (no link). The items carry the current grouping and watchlist epochs.
poll 60 bash -c '[ "$(docker exec -i --user postgres "$0" psql -X -q -A -t -w -U postgres -d threattracker -c "SELECT count(*) FROM tt.grouping_state" 2>/dev/null | tr -d "\r ")" = 1 ]' "$postgres_id" || { fail 'the worker wrote its grouping state'; exit 1; }
fixture_out=$(sqlfile <<'SQL'
SET ROLE tt_worker;
BEGIN;
WITH f(label, source_id, url, title, hours, body, llm, cluster) AS (VALUES
 ('M', 'fx-a', 'https://news.example/post-main', 'Acme Gateway zero-day exploited by APT-E2E', 29,
  '<p>The <strong>Acme</strong> gateway flaw is exploited in a ransomware campaign.</p><ul><li>patch now</li></ul><script>window.__xss=1</script><img src="https://evil.example/p.png" onerror="window.__xss=1"><iframe src="https://evil.example/f"></iframe><a href="https://evil.example/x">click here</a>',
  'LLM says: patch the gateway first.', 'fxcluster'),
 ('B', 'fx-b', 'https://other.example/advisory', 'Acme Gateway advisory repeats the same CVE', 20, '<p>Advisory text.</p>', NULL, NULL),
 ('E', 'fx-a', 'https://news.example/post-mate', 'Acme gateway under attack cluster mate', 10, '<p>Cluster mate.</p>', NULL, 'fxcluster'),
 ('F', 'fx-b', 'https://other.example/roundup', 'APT-E2E campaign roundup', 8, '<p>Roundup.</p>', NULL, NULL),
 ('C', 'fx-a', 'https://news.example/post-none', 'Plain post with no indicators', 6, '<p>Nothing to see.</p>', NULL, NULL),
 ('D', 'fx-a', 'https://news.example/post-dump', 'Big IOC dump', 5, '<p>Many domains.</p>', NULL, NULL),
 ('J', 'fx-a', 'javascript:alert(1)', 'Hostile link item', 4, '<p>Hostile link.</p>', NULL, NULL),
 ('N', 'fx-a', NULL, 'Item without a link', 3, NULL, NULL, NULL))
INSERT INTO tt.items (source_id, canonical_url, url_hash, content_hash, title, title_norm, published_at, fetched_at, text_sanitized, summary_llm, cluster_key, extracted_version, grouping_epoch, watch_epoch)
SELECT f.source_id, f.url, sha256(convert_to('u' || f.label, 'UTF8')), sha256(convert_to('c' || f.label, 'UTF8')), f.title, lower(f.title),
       now() - make_interval(hours => f.hours + 1), now() - make_interval(hours => f.hours), f.body, f.llm, f.cluster, 1, s.grouping_epoch, s.watch_epoch
  FROM f, tt.grouping_state s;
INSERT INTO tt.cves (cve_id, cvss_v3, cvss_v4, severity, epss, epss_percentile, kev, kev_added_at, cwe, vendors, products) VALUES
 ('CVE-2031-1111', 9.8, 9.3, 'CRITICAL', 0.97, 0.999, true, now() - interval '10 days', '{CWE-78}', '{acme}', '{gateway}'),
 ('CVE-2031-2222', 5.4, NULL, 'MEDIUM', NULL, NULL, false, NULL, '{}', '{}', '{}');
INSERT INTO tt.item_cves (item_id, item_fetched_at, cve_id)
SELECT i.id, i.fetched_at, c.id FROM tt.items i, tt.cves c
 WHERE (i.title = 'Acme Gateway zero-day exploited by APT-E2E' AND c.cve_id IN ('CVE-2031-1111', 'CVE-2031-2222'))
    OR (i.title = 'Acme Gateway advisory repeats the same CVE' AND c.cve_id = 'CVE-2031-1111');
INSERT INTO tt.actors (canonical_name, kind) VALUES ('APT-E2E', 'group'), ('Op-E2E', 'campaign');
INSERT INTO tt.item_actors (item_id, item_fetched_at, actor_id)
SELECT i.id, i.fetched_at, a.id FROM tt.items i, tt.actors a
 WHERE (i.title = 'Acme Gateway zero-day exploited by APT-E2E' AND a.canonical_name IN ('APT-E2E', 'Op-E2E'))
    OR (i.title = 'APT-E2E campaign roundup' AND a.canonical_name = 'APT-E2E');
INSERT INTO tt.item_techniques (item_id, item_fetched_at, technique_id)
SELECT i.id, i.fetched_at, t FROM tt.items i, unnest(ARRAY['T1190', 'T1059.001']) t WHERE i.title = 'Acme Gateway zero-day exploited by APT-E2E';
INSERT INTO tt.item_watch (item_id, item_fetched_at, reason)
SELECT id, fetched_at, 'keyword:ransomware' FROM tt.items WHERE title = 'Acme Gateway zero-day exploited by APT-E2E';
WITH v(title, type, value, conf, src) AS (VALUES
 ('Acme Gateway zero-day exploited by APT-E2E', 'ipv4', '185.220.101.5', 0.90, 'regex'),
 ('Acme Gateway zero-day exploited by APT-E2E', 'ipv4', '91.92.109.43', 0.80, 'regex'),
 ('Acme Gateway zero-day exploited by APT-E2E', 'ipv6', '2a0b:f4c2::1', 0.70, 'regex'),
 ('Acme Gateway zero-day exploited by APT-E2E', 'domain', 'evil-c2.example.com', 0.70, 'regex'),
 ('Acme Gateway zero-day exploited by APT-E2E', 'domain', 'bad.example.org', 0.60, 'llm'),
 ('Acme Gateway zero-day exploited by APT-E2E', 'url', 'http://evil-c2.example.com/payload.bin', 0.85, 'regex'),
 ('Acme Gateway zero-day exploited by APT-E2E', 'md5', 'd41d8cd98f00b204e9800998ecf8427e', 0.90, 'regex'),
 ('Acme Gateway zero-day exploited by APT-E2E', 'sha256', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 0.95, 'regex'),
 ('Acme Gateway zero-day exploited by APT-E2E', 'filename', 'dropper.exe', 0.50, 'regex'),
 ('Acme Gateway zero-day exploited by APT-E2E', 'filename', '@odd.exe', 0.45, 'regex'),
 ('Acme Gateway zero-day exploited by APT-E2E', 'filename', ' ' || chr(9) || '=1+1.exe', 0.45, 'regex'),
 ('Acme Gateway zero-day exploited by APT-E2E', 'filepath', 'C:\Users\Public\x.dll', 0.50, 'regex'),
 ('Acme Gateway zero-day exploited by APT-E2E', 'registry', 'HKLM\Software\Run\evil', 0.75, 'regex'),
 ('Acme Gateway zero-day exploited by APT-E2E', 'email', 'phish@evil-c2.example.com', 0.70, 'regex'),
 ('Acme Gateway zero-day exploited by APT-E2E', 'btc', 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh', 0.75, 'regex'),
 ('Acme Gateway zero-day exploited by APT-E2E', 'asn', 'AS13335', 0.60, 'regex'),
 ('Acme Gateway zero-day exploited by APT-E2E', 'location', 'Russia', 0.40, 'regex'),
 ('Acme Gateway advisory repeats the same CVE', 'ipv4', '185.220.101.5', 0.80, 'regex'),
 ('Acme Gateway advisory repeats the same CVE', 'domain', 'evil-c2.example.com', 0.70, 'regex'),
 ('Acme Gateway advisory repeats the same CVE', 'domain', 'extra-b.example.net', 0.65, 'regex')),
 big(title, type, value, conf, src) AS (SELECT 'Big IOC dump', 'domain', 'dump-' || n || '.example.net', 0.5::real, 'regex' FROM generate_series(1, 120) n),
 allv AS (SELECT title, type, value, conf::real, src FROM v UNION ALL SELECT title, type, value, conf, src FROM big),
 ins AS (INSERT INTO tt.iocs (type, value_norm) SELECT DISTINCT type, value FROM allv RETURNING id, type, value_norm)
INSERT INTO tt.item_iocs (item_id, item_fetched_at, ioc_id, confidence, source)
SELECT i.id, i.fetched_at, ins.id, a.conf, a.src FROM allv a
  JOIN ins ON ins.type = a.type AND ins.value_norm = a.value JOIN tt.items i ON i.title = a.title;
COMMIT;
RESET ROLE;
SET ROLE tt_web;
INSERT INTO tt.item_marks (user_id, item_id, item_fetched_at, hidden)
SELECT u.id, i.id, i.fetched_at, true FROM tt.users u, tt.items i WHERE u.username = 'e2e-other' AND i.title = 'Acme gateway under attack cluster mate';
SQL
)
if [ -z "$fixture_out" ]; then pass 'seed fixture items as tt_worker and marks as tt_web'; else fail 'seed fixture items as tt_worker and marks as tt_web'; printf '%s\n' "$fixture_out" | redact | head -n 10; exit 1; fi
fixture_items=$(sql 'SELECT count(*) FROM tt.items')
fixture_iocs=$(sql 'SELECT count(*) FROM tt.item_iocs')
if [ "$fixture_items" = 8 ] && [ "$fixture_iocs" = 140 ]; then pass 'the fixture holds 8 items and 140 item-indicator links'; else fail "the fixture holds 8 items and 140 links (got $fixture_items and $fixture_iocs)"; fi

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
  (cd "$repo_root/web" && TT_UI_SPEC="$1" npx playwright test --config e2e/ui.config.ts) >"$2" 2>&1
}

if run_spec item.spec.ts "$scratch/item.log"; then browser_status=0; else browser_status=1; fi
while IFS= read -r line; do
  case "$line" in
    PASS\ *) pass "${line#PASS }" ;;
    FAIL\ *) fail "${line#FAIL }" ;;
    "     "*) printf '%s\n' "$line" | redact ;;
  esac
done <"$scratch/item.log"
if [ "$browser_status" -ne 0 ] && ! grep -q '^FAIL ' "$scratch/item.log"; then fail 'browser proof runner'; redact <"$scratch/item.log" | tail -n 30; fi

# ── STIX: the pinned validator accepts every export and rejects a broken one ──
stix_py='
import glob, os, sys
from stix2validator import ValidationOptions, validate_file
opts = ValidationOptions(version="2.1")
for path in sorted(glob.glob("/data/*.stix.json")) + sorted(glob.glob("/data/invalid/*.json")):
    r = validate_file(path, opts)
    should = not path.startswith("/data/invalid/")
    ok = r.is_valid == should
    print(("OK " if ok else "BAD ") + os.path.relpath(path, "/data") + (" valid" if r.is_valid else " invalid"))
    if not ok:
        for e in r.errors[:5]:
            print("     " + str(e)[:200])
'
if docker run --rm --name "$stix_container" -v "$scratch/out:/data:ro" -v "$repo_root/scripts/item-stix-requirements.txt:/req.txt:ro" "$stix_image" \
  sh -c 'pip install -q --no-cache-dir --root-user-action=ignore --disable-pip-version-check -r /req.txt >/dev/null 2>&1 && python -I -c "$0"' "$stix_py" >"$scratch/stix.log" 2>&1; then stix_status=0; else stix_status=1; fi
stix_ok=$(grep -c '^OK ' "$scratch/stix.log")
stix_bad=$(grep -c '^BAD ' "$scratch/stix.log")
if [ "$stix_status" -eq 0 ] && [ "$stix_bad" -eq 0 ] && [ "$stix_ok" -ge 3 ]; then pass "stix2-validator (pinned): $stix_ok exported bundles valid, the deliberately broken bundle rejected"; else fail "stix2-validator (pinned): ok=$stix_ok bad=$stix_bad"; redact <"$scratch/stix.log" | tail -n 15; fi

# ── Negative proofs: the same checks against deliberately broken builds ───
new_session() {
  TT_UI_SESSION=$(rand_token)
  export TT_UI_SESSION
  sql "SET ROLE tt_web; INSERT INTO tt.sessions (id_hash, user_id, expires_at, reauth_at) SELECT sha256(convert_to('$TT_UI_SESSION', 'UTF8')), id, now() + interval '3 hours', now() FROM tt.users WHERE username='e2e'" >/dev/null
}
swap_break() {
  export TT_ITEM_IMAGE="$project-broken:local" TT_E2E_BREAK="$1"
  if ! { "${compose[@]}" up -d --no-deps --force-recreate web && "$repo_root/scripts/unlock.sh"; } >"$scratch/swap.log" 2>&1; then
    fail "start the broken build ($1)"; redact <"$scratch/swap.log" | tail -n 20; return 1
  fi
  if ! poll 60 bash -c '[ "$(docker inspect -f "{{.State.Health.Status}}" "$0" 2>/dev/null)" = healthy ]' "$(cid web)"; then fail "the broken build ($1) did not become healthy"; return 1; fi
  if ! poll 20 check_session; then fail "the broken build ($1) rejected the seeded session"; return 1; fi
}
# expect_leak FAULT KIND LABEL: the neg spec prints LEAK when its check failed on
# the broken build. KIND server: the fault is switched on in web (TT_E2E_BREAK);
# web: it is switched on in the browser (the image is the same).
expect_leak() {
  neg_ran=$((neg_ran + 1))
  new_session
  if [ "$2" = server ]; then swap_break "$1" || return; else swap_break "" || return; fi
  if TT_ITEM_NEG="$1" run_spec item-neg.spec.ts "$scratch/neg-$1.log" && grep -q '^LEAK ' "$scratch/neg-$1.log"; then
    pass "negative: $3"
  else
    fail "negative: $3 (the broken build was not caught)"; redact <"$scratch/neg-$1.log" | tail -n 8
  fi
}
if [ -n "${TT_ITEM_SKIP_NEG:-}" ]; then echo "negative proofs skipped (TT_ITEM_SKIP_NEG is set; a full run never sets it)"; exit "$([ "$failed" -eq 0 ] && echo 0 || echo 1)"; fi
echo "negative: building the deliberately broken image"
if docker build -q --build-arg GO_TAGS=brokensrc --build-arg VITE_TT_BREAK=1 -t "$project-broken:local" "$repo_root" >"$scratch/nb.log" 2>&1; then pass 'build the deliberately broken image'; else fail 'build the deliberately broken image'; redact <"$scratch/nb.log" | tail -n 20; exit 1; fi
expect_leak item-counts server 'with the IOC counts computed apart from the lists the collapsed line no longer equals the expanded lists'
expect_leak item-marks-user server 'with marks written for every user, another user gets a mark too'
expect_leak item-marks-nowrite server 'with the marks write removed a mark never persists'
expect_leak item-csrf server 'with the CSRF check removed a marks write with no token is accepted'
expect_leak item-export-defanged server 'with defanged values in the STIX patterns the export no longer carries the raw value'
expect_leak ioc-link web 'with an IOC rendered as a link the "no IOC is a link" check fails'
expect_leak ioc-zero-counts web 'with zero counts shown the collapsed line is no longer the fixed, zero-free line'
expect_leak ioc-order web 'with the groups in another order the collapsed line is not in the fixed order'
expect_leak title-rel web 'without noopener the title link check fails'
expect_leak llm-marker-always web 'with the LLM marker always shown it appears on an item with no LLM summary'
printf 'negative proofs executed: %s (expected %s)\n' "$neg_ran" "$neg_expected"
if [ "$neg_ran" -eq "$neg_expected" ]; then pass "every negative proof ran ($neg_ran of $neg_expected)"; else fail "negative proofs executed: $neg_ran, expected $neg_expected"; fi

[ "$failed" -eq 0 ]
