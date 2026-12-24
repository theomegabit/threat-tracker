#!/usr/bin/env bash
# End-to-end proof for the integration framework (design §8.5, §10, §12.2): one
# card per integration in the UI with toggle, fields, Save and Test; saving
# writes the config file and a hand edit shows on the open page; "Test" is
# queued by web (which holds no secret and has no way out) and run by the worker
# through the egress proxy; the daily cap stops calls at N a day; a disabled or
# incomplete integration makes zero calls, however it was switched; a secret
# field can never be written by a settings save; requests without a session or
# the CSRF header are refused; zero CSP violations.
#
# The only integration with a client in this card is a mock that exists only in
# the e2e build (tag e2e): it makes one GET per candidate item to a fixture
# standing in for "the public internet" (mock.test, a wildcard DNS server on a
# public-range address, reached only through the egress proxy), so the suite
# needs no internet. The browser is a real Chromium driving the real Compose
# stack.
#
# Isolation: one unique Compose project and one free loopback port per run; the
# suite only touches containers, networks, volumes and images of its own
# project and cleans them up on exit, abort or failure. No secret is printed:
# the seeded session token and the CSRF token stay in the environment, and every
# log shown on a failure goes through redact().
#
# Time is compressed: the worker is built with the e2e tag and runs an
# integration's interval 60 times faster (a one-minute interval is one second).
# A day for the cap stays a UTC day, so a run waits out the last minutes before
# UTC midnight rather than straddle it.
#
# Negative proofs: one image is built with the e2e and brokensrc tags; eight
# faults are switched on one at a time (TT_E2E_BREAK) and the matching check must
# show the forbidden behaviour each time. A full run must execute all eight (it
# counts them).
#
# Needs bash, Docker with Compose, Go, Node/npm, Python 3, curl, openssl.
# TT_UI_BROWSER_DOCKER=1 uses a disposable pinned Chromium container instead of
# a native one. INTEGRATIONS_E2E_SKIP_NEG skips the negative proofs (for quick
# local runs; a full run never sets it).
set -uo pipefail
repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-integrations-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-integrations-e2e.XXXXXX") || exit 1
export BUILDX_CONFIG="$scratch/buildx"
export npm_config_cache="${npm_config_cache:-$scratch/npm-cache}"
export PLAYWRIGHT_BROWSERS_PATH="${PLAYWRIGHT_BROWSERS_PATH:-$scratch/browsers}"
passed=0
failed=0
neg_ran=0
neg_expected=8 # the number of expect_leak calls below; update it with the list
stack_up=0
last=
browser_container="$project-browser"
images=("$project:local" "$project-postgres:local" "$project-smokescreen:local" "$project-broken:local")
scale=60 # an integration's interval runs this many times faster

pass() { passed=$((passed + 1)); printf 'PASS %s\n' "$1"; }
fail() {
  failed=$((failed + 1))
  printf 'FAIL %s\n' "$1"
  if [ -n "$last" ]; then printf '     got: %s\n' "$(printf '%s' "$last" | redact | head -c 600)"; fi
}
# check LABEL CMD...: CMD may leave a note in $last, which is shown on failure.
check() {
  local label=$1
  shift
  last=
  if "$@"; then pass "$label"; else fail "$label"; fi
}
poll() {
  local n=$1
  shift
  for _ in $(seq 1 "$n"); do "$@" && return 0; sleep 1; done
  return 1
}

# give_back_scratch: chown the scratch tree to the host user from a throwaway
# root container of this run (the postgres image has a shell and chown).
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
  last=
  if [ "$stack_up" -eq 1 ]; then
    if "${compose[@]}" down -v --remove-orphans >"$scratch/cleanup.log" 2>&1; then pass 'cleanup isolated compose project and volumes'; else fail 'cleanup isolated compose project and volumes'; fi
  fi
  if docker container inspect "$browser_container" >/dev/null 2>&1; then
    if docker rm -fv "$browser_container" >/dev/null 2>&1; then pass 'cleanup Chromium container'; else fail 'cleanup Chromium container'; fi
  fi
  give_back_scratch
  docker network rm "$project-probe" >/dev/null 2>&1 || true
  docker image rm "${images[@]}" >/dev/null 2>&1 || true
  left=$(docker ps -a -q --filter "label=com.docker.compose.project=$project" 2>/dev/null | wc -l | tr -d ' ')
  left_nets=$(docker network ls -q --filter "label=com.docker.compose.project=$project" 2>/dev/null | wc -l | tr -d ' ')
  left_vols=$(docker volume ls -q --filter "label=com.docker.compose.project=$project" 2>/dev/null | wc -l | tr -d ' ')
  left_imgs=$(docker image ls -q "$project*" 2>/dev/null | wc -l | tr -d ' ')
  left_probe=$(docker network ls -q --filter "name=^$project-probe\$" 2>/dev/null | wc -l | tr -d ' ')
  left_helper=$(docker ps -a -q --filter "name=^$project-" 2>/dev/null | wc -l | tr -d ' ')
  if [ "$left$left_nets$left_vols$left_imgs$left_probe$left_helper" = 000000 ]; then pass 'no containers, networks, volumes or images of this run remain'; else fail "leftovers: containers=$left networks=$left_nets volumes=$left_vols images=$left_imgs probe-network=$left_probe helpers=$left_helper"; fi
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

for tool in docker python3 curl openssl node npm go; do
  command -v "$tool" >/dev/null 2>&1 || { fail "$tool is required"; exit 1; }
done

# ── Setup ─────────────────────────────────────────────────────────────────

pick_prefix() { # FIRST-OCTET: a /24 nobody else uses, found by creating a probe network
  local first=$1 b c
  for _ in $(seq 1 40); do
    b=$((100 + RANDOM % 100))
    c=$((RANDOM % 256))
    if docker network create --subnet "$first.$b.$c.0/24" "$project-probe" >/dev/null 2>&1; then
      docker network rm "$project-probe" >/dev/null 2>&1
      printf '%s.%s.%s' "$first" "$b" "$c"
      return 0
    fi
  done
  return 1
}
free_port() { python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
pub_prefix=$(pick_prefix 11) || { fail 'find a free public-range test subnet'; exit 1; }
pub_ip="$pub_prefix.10"
pass "test subnet chosen (public-range $pub_prefix.0/24)"
TT_PORT=$(free_port) || exit 1
ctl_port=$(free_port) || exit 1

cat >"$scratch/compose.integrations.yaml" <<YAML
services:
  web:
    image: \${TT_SRC_IMAGE:-$project:local}
    build:
      args:
        GO_TAGS: e2e
    environment:
      TT_E2E_BREAK: "\${TT_E2E_BREAK:-}"
  worker:
    image: \${TT_SRC_IMAGE:-$project:local}
    build:
      args:
        GO_TAGS: e2e
    environment:
      TT_E2E_TIME_SCALE: "$scale"
      TT_E2E_BREAK: "\${TT_E2E_BREAK:-}"
  migrate:
    image: $project:local
    build:
      args:
        GO_TAGS: e2e
  postgres:
    image: $project-postgres:local
  egress-proxy:
    image: $project-smokescreen:local
    # The proxy checks the config file with ttconfigcheck, which must know the
    # e2e-only mock section or it refuses the whole file.
    build:
      args:
        CHECK_TAGS: e2e
    dns: [$pub_ip]
    networks:
      pub: {}
  fixture:
    image: $project:local
    command: ["integrations-fixture", "$pub_ip"]
    user: "65532:65532"
    sysctls: {net.ipv4.ip_unprivileged_port_start: "0"}
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    read_only: true
    ports:
      - "127.0.0.1:$ctl_port:9000"
    networks:
      pub: {ipv4_address: $pub_ip}
      ctl: {}
networks:
  pub:
    ipam: {config: [{subnet: "$pub_prefix.0/24"}]}
  ctl: {}
YAML

mkdir -p "$scratch/config" "$scratch/secrets" "$scratch/certs"
# web (uid 65532) saves the config through the UI endpoints, so the directory is
# open to it (a throwaway scratch directory; it holds references, never secrets).
chmod 0777 "$scratch/config"
chmod 0755 "$scratch/certs"
export TT_CONFIG_DIR="$scratch/config" TT_CERTS_DIR="$scratch/certs" TT_CONFIG="$scratch/config/threattracker.yaml"
export TT_SECRETS_STORE="$scratch/secrets" TT_SECRETS_STAGE="$scratch/run-secrets"
export TT_BIND_ADDR=127.0.0.1 TT_PORT
export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="$repo_root/compose.yaml:$scratch/compose.integrations.yaml"
compose=(docker compose -p "$project" --project-directory "$repo_root" -f "$repo_root/compose.yaml" -f "$scratch/compose.integrations.yaml")
printf 'server:\n  bind_addr: 127.0.0.1\n  hostname: localhost\n  port: %s\n' "$TT_PORT" >"$TT_CONFIG"
if (umask 077 && env TT_SECRETS_PROVIDER=file "$repo_root/scripts/init.sh" >"$scratch/init.log" 2>&1); then pass 'generate isolated startup secrets'; else fail 'generate isolated startup secrets'; redact <"$scratch/init.log" | tail -n 20; exit 1; fi
chmod -R a+rwX "$scratch/config"
# Two placeholder keys the starting config references (test values made for this
# run); the worker loads them at unlock. A secret reference must never reach a
# page or an API answer, so the suite looks for these names.
printf '%s' "$(openssl rand -hex 16)" >"$scratch/secrets/int_nvd_key"
printf '%s' "$(openssl rand -hex 16)" >"$scratch/secrets/int_brave_key"
chmod 0600 "$scratch/secrets/int_nvd_key" "$scratch/secrets/int_brave_key"
cp "$TT_CONFIG" "$scratch/init.yaml"
if grep -Eq '^(sources|integrations):' "$scratch/init.yaml"; then fail 'the base config must not set sources or integrations (the suite appends them)'; exit 1; fi

# The settings apply_config writes for the mock integration.
M_ENABLED=false M_ENDPOINT=http://mock.test/lookup M_CAP=3 M_INTERVAL=1m M_LOOKBACK=7d
# apply_config: the base config plus the current settings, swapped in atomically
# as an editor would. nvd and websearch carry saved references (the key files
# exist, so unlock delivers them) while off.
apply_config() {
  {
    cat "$scratch/init.yaml"
    printf 'integrations:\n'
    printf '  nvd:\n    enabled: false\n    api_key: file:///run/secrets/int_nvd_key\n'
    printf '  websearch:\n    enabled: false\n    provider: brave\n    brave:\n      api_key: file:///run/secrets/int_brave_key\n'
    printf '  mock:\n    enabled: %s\n    endpoint: "%s"\n    interval: %s\n    daily_cap: %s\n    lookback: %s\n' "$M_ENABLED" "$M_ENDPOINT" "$M_INTERVAL" "$M_CAP" "$M_LOOKBACK"
  } >"$scratch/config/.new" && chmod 0644 "$scratch/config/.new" && mv "$scratch/config/.new" "$TT_CONFIG"
}
apply_config
validate_config() { (cd "$repo_root" && go run -tags e2e ./cmd/threattracker config validate >/dev/null 2>"$scratch/validate.log"); }
if validate_config; then pass 'the starting config is valid (e2e build)'; else fail 'the starting config is valid (e2e build)'; redact <"$scratch/validate.log" | head -n 10; exit 1; fi
if (cd "$repo_root" && go run ./cmd/threattracker config validate >/dev/null 2>"$scratch/validate2.log"); then fail 'a real build refuses the mock section'; else pass 'a real build refuses an integrations.mock section (the mock exists only in the e2e build)'; fi

stack_up=1
echo "build: image, postgres and proxy (several minutes the first time)"
if "${compose[@]}" build >"$scratch/build.log" 2>&1; then pass 'build the e2e-tagged image and the proxy'; else fail 'build the e2e-tagged image and the proxy'; redact <"$scratch/build.log" | tail -n 40; exit 1; fi
if "$repo_root/scripts/unlock.sh" >"$scratch/unlock.log" 2>&1; then pass 'start and unlock the stack'; else fail 'start and unlock the stack'; redact <"$scratch/unlock.log" | tail -n 40; "${compose[@]}" logs --no-color --tail=40 2>&1 | redact; exit 1; fi
if "${compose[@]}" up -d --no-deps fixture >"$scratch/fixture.log" 2>&1; then pass 'start the fixture (mock provider and DNS on a public-range address)'; else fail 'start the fixture'; redact <"$scratch/fixture.log"; exit 1; fi

cid() { "${compose[@]}" ps -aq "$1" 2>/dev/null | head -n 1; }
health_of() { docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$1" 2>/dev/null; }
all_healthy() { for s in web worker postgres egress-proxy; do [ "$(health_of "$(cid "$s")")" = healthy ] || return 1; done; }
if poll 90 all_healthy; then pass 'web, worker, egress-proxy and postgres healthy'; else fail 'web, worker, egress-proxy and postgres healthy'; "${compose[@]}" ps; "${compose[@]}" logs --no-color --tail=40 2>&1 | redact; exit 1; fi
postgres_id=$(cid postgres)
if poll 60 bash -c 'docker logs "$0" 2>&1 | grep -q "egress policy loaded"' "$(cid egress-proxy)"; then pass 'egress-proxy loaded its first policy'; else fail 'egress-proxy loaded its first policy'; exit 1; fi
ctl() { curl -s --noproxy '*' --max-time 5 "$@"; }
if poll 30 bash -c "curl -s --noproxy '*' --max-time 3 http://127.0.0.1:$ctl_port/ctl/ping | grep -q pong"; then pass 'fixture control port answers'; else fail 'fixture control port answers'; exit 1; fi
if poll 60 bash -c 'docker logs "$0" 2>&1 | grep -q "integrations started"' "$(cid worker)"; then pass 'the worker started the integration framework'; else fail 'the worker started the integration framework'; exit 1; fi

# ── Helpers ───────────────────────────────────────────────────────────────

sql() { docker exec -i --user postgres "$postgres_id" psql -X -q -A -t -w -v ON_ERROR_STOP=1 -U postgres -d threattracker -c "$1" 2>&1 | tr -d '\r'; }
# wsql SQL: the statements as the worker's database role; websql as web's.
wsql() { sql "SET ROLE tt_worker; $1"; }
websql() { sql "SET ROLE tt_web; $1"; }
fx_log() { ctl "http://127.0.0.1:$ctl_port/ctl/log"; }
fx_count() { fx_log | grep -c .; }
fx_sched() { fx_log | awk '$3 == 0' | wc -l | tr -d ' '; }
fx_tests() { fx_log | awk '$3 == 1' | wc -l | tr -d ' '; }
fx_queries() { fx_log | awk '$3 == 0 {print $2}'; }
fx_ctl() { ctl "http://127.0.0.1:$ctl_port/ctl/$1" >/dev/null; }
fx_ge() { [ "$(fx_count)" -ge "$1" ]; }
test_result_now() { sql "SELECT coalesce(last_test_result, '') FROM tt.integration_state WHERE integration_id = 'mock'"; }
has_test_result() { [ -n "$(test_result_now)" ]; }
result_not() { [ "$(test_result_now)" != "$1" ]; }
fx_reset() { fx_ctl reset; }
file_hash() { openssl dgst -sha256 "$TT_CONFIG" | sed 's/^.*= //'; }

# An authenticated session for the browser and for curl. The sign-in flows have
# their own suite (auth-e2e): a signed-in user and session are seeded straight
# into the database; the browser carries the cookie.
TT_UI_SESSION=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
sql "INSERT INTO tt.users (username, auth_mode) VALUES ('e2e', 'passkey-only');
INSERT INTO tt.webauthn_credentials (user_id, credential_id, public_key) SELECT id, '\\x0102030405', '\\x00' FROM tt.users WHERE username='e2e';
INSERT INTO tt.sessions (id_hash, user_id, expires_at, reauth_at) SELECT sha256(convert_to('$TT_UI_SESSION', 'UTF8')), id, now() + interval '3 hours', now() FROM tt.users WHERE username='e2e'" >/dev/null
export TT_UI_SESSION
# web decided at start-up that no account exists (first-run setup); restart it
# (and unlock again, a restarted web is locked) so it sees the seeded account.
if ! { "${compose[@]}" restart web && "$repo_root/scripts/unlock.sh"; } >"$scratch/restart.log" 2>&1; then fail 'restart web to see the seeded account'; redact <"$scratch/restart.log" | tail -n 20; exit 1; fi
poll 60 all_healthy || { fail 'web healthy after the restart'; exit 1; }
export TT_UI_URL="https://localhost:$TT_PORT" TT_UI_CONFIG="$TT_CONFIG" TT_UI_POSTGRES="$postgres_id" TT_INT_CTL="http://127.0.0.1:$ctl_port"
jar() { printf '__Host-tt_session=%s' "$TT_UI_SESSION"; }
csrf_token() { curl -sk --noproxy '*' --max-time 10 -H "Cookie: $(jar)" "$TT_UI_URL/api/session" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("csrf","") if d.get("authenticated") else "")'; }
check_session() { [ -n "$(csrf_token)" ]; }
if check_session; then pass 'a seeded signed-in session is accepted by web'; else fail 'a seeded signed-in session is accepted by web'; exit 1; fi
CSRF=$(csrf_token)
# req METHOD PATH [JSON]: the status goes to $code, the answer to $scratch/resp.json.
req() {
  code=$(curl -sk --noproxy '*' --max-time 20 -o "$scratch/resp.json" -w '%{http_code}' -X "$1" -H "Cookie: $(jar)" -H "X-TT-CSRF: $CSRF" -H 'Content-Type: application/json' ${3:+--data "$3"} "$TT_UI_URL/api/$2")
}
req_nocsrf() { code=$(curl -sk --noproxy '*' --max-time 20 -o "$scratch/resp.json" -w '%{http_code}' -X "$1" -H "Cookie: $(jar)" -H 'Content-Type: application/json' ${3:+--data "$3"} "$TT_UI_URL/api/$2"); }
req_anon() { code=$(curl -sk --noproxy '*' --max-time 20 -o "$scratch/resp.json" -w '%{http_code}' -X "$1" -H 'Content-Type: application/json' ${3:+--data "$3"} "$TT_UI_URL/api/$2"); }
resp_get() { python3 -c 'import json,sys
d = json.load(open(sys.argv[1]))
for k in sys.argv[2].split("."):
    d = d.get(k) if isinstance(d, dict) else None
print("" if d is None else d)' "$scratch/resp.json" "$1"; }
# mock_get PATH: a value of the mock card in GET /api/integrations.
mock_get() {
  req GET integrations
  python3 -c 'import json,sys
d = next(i for i in json.load(open(sys.argv[1]))["integrations"] if i["id"] == "mock")
for k in sys.argv[2].split("."):
    d = d.get(k) if isinstance(d, dict) else None
print("" if d is None else d)' "$scratch/resp.json" "$1"
}
# put_mock JSON: a save of the mock with the current base hash merged in.
put_mock() {
  req GET integrations
  local base body
  base=$(resp_get hash)
  body=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); d["base"]=sys.argv[2]; print(json.dumps(d))' "$1" "$base")
  req PUT integrations/mock "$body"
}
# settle: web and the worker have read the file as it is now (the watcher polls every 2 s).
settle() {
  local want
  want=$(file_hash)
  poll 30 bash -c "curl -sk --noproxy '*' -H 'Cookie: __Host-tt_session=$TT_UI_SESSION' $TT_UI_URL/api/integrations | grep -q '\"hash\":\"$want\"'" || true
  sleep 4
}
# reset_state: the base config with the current M_ settings, no items, no state, a clean fixture.
reset_state() {
  apply_config
  settle
  sql 'TRUNCATE tt.items, tt.cves, tt.integration_state, tt.integration_test_requests CASCADE' >/dev/null
  fx_reset
}
# Wait out the last two minutes before UTC midnight: the cap counts UTC days.
avoid_midnight() {
  local left
  left=$((86400 - $(date -u +%s) % 86400))
  if [ "$left" -lt 150 ]; then echo "waiting $((left + 5)) s for UTC midnight to pass"; sleep $((left + 5)); fi
}

# Items for the cap, order and lookback checks. Ranking is KEV first, then the
# highest CVSS, then the newest; k1 is the oldest of the ranked ones, so the
# order cannot come from the age alone. "old" is outside the 7-day lookback.
#   queries in order: CVE-2031-2001 (KEV), CVE-2031-2002 (9.0), CVE-2031-2003 (5.0),
#   then http://fx/n1 (2 h) ... http://fx/n7 (8 h). Never http://fx/old.
seed_items() {
  wsql "BEGIN;
INSERT INTO tt.cves (cve_id, cvss_v3, kev) VALUES ('CVE-2031-2001', 9.8, true), ('CVE-2031-2002', 9.0, false), ('CVE-2031-2003', 5.0, false);
WITH fx(label, h, title) AS (VALUES
  ('k1', 30, 'KEV item'), ('h1', 20, 'High item'), ('m1', 1, 'Medium item'),
  ('n1', 2, 'Plain 1'), ('n2', 3, 'Plain 2'), ('n3', 4, 'Plain 3'), ('n4', 5, 'Plain 4'), ('n5', 6, 'Plain 5'), ('n6', 7, 'Plain 6'), ('n7', 8, 'Plain 7'),
  ('old', 720, 'Old item'))
INSERT INTO tt.items (source_id, canonical_url, url_hash, content_hash, title, title_norm, published_at, fetched_at, extracted_version)
  SELECT 'fx-int', 'http://fx/' || label, sha256(convert_to('u' || label, 'UTF8')), sha256(convert_to('c' || label, 'UTF8')), title, lower(title),
         now() - h * interval '1 hour', now() - h * interval '1 hour', 1 FROM fx;
INSERT INTO tt.item_cves (item_id, item_fetched_at, cve_id)
  SELECT i.id, i.fetched_at, c.id FROM (VALUES ('k1','CVE-2031-2001'), ('h1','CVE-2031-2002'), ('m1','CVE-2031-2003')) l(label, cve)
    JOIN tt.items i ON i.canonical_url = 'http://fx/' || l.label JOIN tt.cves c ON c.cve_id = l.cve;
COMMIT;" >"$scratch/seed.log" 2>&1 && [ "$(sql 'SELECT count(*) FROM tt.items')" = 11 ]
}
want_order() { printf '%s\n' CVE-2031-2001 CVE-2031-2002 CVE-2031-2003 http://fx/n1 http://fx/n2 http://fx/n3 http://fx/n4 http://fx/n5 http://fx/n6 http://fx/n7; }
state_calls() { sql "SELECT coalesce((SELECT calls_today FROM tt.integration_state WHERE integration_id = 'mock'), 0)"; }

# ── Scenario: switched off, or incomplete, makes zero calls ───────────────
avoid_midnight
M_ENABLED=false M_CAP=50
reset_state
if seed_items; then pass 'seed 11 items: three ranked by KEV and CVSS, seven plain, one older than the lookback'; else fail 'seed the items'; redact <"$scratch/seed.log" | tail -n 8; exit 1; fi
scn_off() {
  sleep 9
  off_calls=$(fx_count)
  off_rows=$(sql "SELECT count(*) FROM tt.integration_state WHERE integration_id = 'mock'")
}
scn_off
chk_off() { last="requests to the mock: $off_calls; state rows: $off_rows"; [ "$off_calls" = 0 ] && [ "$off_rows" = 0 ]; }
check 'disabled: with candidates waiting and many intervals passed, the mock gets zero requests and no state row is written' chk_off

# Enabled in the file but without its required endpoint: the file is invalid, so
# web and the worker keep the last valid (disabled) configuration.
scn_incomplete() {
  {
    cat "$scratch/init.yaml"
    printf 'integrations:\n  mock:\n    enabled: true\n    endpoint: ""\n    interval: 1m\n    daily_cap: 50\n    lookback: 7d\n'
  } >"$scratch/config/.new" && chmod 0644 "$scratch/config/.new" && mv "$scratch/config/.new" "$TT_CONFIG"
  sleep 9
  inc_calls=$(fx_count)
  req GET integrations
  inc_code=$code
}
scn_incomplete
chk_incomplete() { last="requests: $inc_calls; GET /api/integrations while the file is invalid: $inc_code"; [ "$inc_calls" = 0 ] && [ "$inc_code" = 409 ]; }
check 'enabled without its required field (a hand edit the validator refuses): zero requests, and the page API says the file is invalid' chk_incomplete
apply_config
settle

# ── Scenario: refusals ────────────────────────────────────────────────────
chk_anon() {
  req_anon GET integrations; a=$code
  req_anon PUT integrations/mock '{"base":"x","enabled":true}'; b=$code
  req_anon POST integrations/mock/test '{}'; c=$code
  last="signed-out GET/PUT/POST: $a $b $c"
  [ "$a" = 401 ] && { [ "$b" = 401 ] || [ "$b" = 403 ]; } && { [ "$c" = 401 ] || [ "$c" = 403 ]; }
}
check 'signed-out requests are refused (GET 401; PUT and Test 401 or 403)' chk_anon
chk_csrf() {
  local h before
  req GET integrations; h=$(resp_get hash); before=$(file_hash)
  req_nocsrf PUT integrations/mock "{\"base\":\"$h\",\"enabled\":false,\"daily_cap\":11}"; a=$code
  req_nocsrf POST integrations/mock/test '{}'; b=$code
  last="PUT without the CSRF header: $a; Test without it: $b; file changed: $([ "$(file_hash)" = "$before" ] && echo no || echo yes)"
  [ "$a" = 403 ] && [ "$b" = 403 ] && [ "$(file_hash)" = "$before" ]
}
check 'a save or a test without the CSRF header is refused (403) and writes nothing' chk_csrf
chk_missing() {
  local before
  before=$(file_hash)
  put_mock '{"enabled":true,"fields":{"endpoint":""}}'
  last="status $code, error: $(resp_get error), missing: $(resp_get missing)"
  [ "$code" = 400 ] && [[ $(resp_get error) == *Endpoint* ]] && [ "$(file_hash)" = "$before" ]
}
check 'turning an integration on without its required field is refused (400) and names the field' chk_missing
chk_secret_put() {
  local before h
  before=$(file_hash)
  req GET integrations; h=$(resp_get hash)
  req PUT integrations/nvd "{\"base\":\"$h\",\"fields\":{\"api_key\":\"op://Evil/Item/api_key\"}}"; a=$code; ea=$(resp_get error)
  req PUT integrations/websearch "{\"base\":\"$h\",\"fields\":{\"brave_api_key\":\"op://Evil/Item/api_key\"}}"; b=$code
  req PUT integrations/x "{\"base\":\"$h\",\"fields\":{\"bearer_token\":\"sealed:v1:AAAA\"}}"; c=$code
  last="nvd api_key: $a ($ea); websearch brave_api_key: $b; x bearer_token: $c; file changed: $([ "$(file_hash)" = "$before" ] && echo no || echo yes); file names Evil: $(grep -c Evil "$TT_CONFIG")"
  [ "$a" = 400 ] && [ "$b" = 400 ] && [ "$c" = 400 ] && [ "$(file_hash)" = "$before" ] && ! grep -q Evil "$TT_CONFIG"
}
check 'a settings save refuses every secret field (400, file untouched): secrets are written only through the secret endpoints' chk_secret_put
chk_bounds() {
  local h before bad=""
  before=$(file_hash)
  req GET integrations; h=$(resp_get hash)
  for body in '"interval":"5s"' '"interval":"45d"' '"daily_cap":-1' '"daily_cap":100001' '"lookback":"5m"' '"lookback":"200d"' '"fields":{"nope":"x"}' '"fields":{"endpoint":"ftp://x"}' '"fields":{"endpoint":"http://u:p@mock.test/"}' '"provider":"brave"'; do
    req PUT integrations/mock "{\"base\":\"$h\",$body}"
    [ "$code" = 400 ] || bad="$bad [$body -> $code]"
  done
  req PUT integrations/nope "{\"base\":\"$h\"}"; [ "$code" = 404 ] || bad="$bad [unknown integration -> $code]"
  req PUT integrations/mock '{"enabled":false}'; [ "$code" = 400 ] || bad="$bad [no base -> $code]"
  req PUT integrations/hackernews "{\"base\":\"$h\",\"lookback\":\"1d\",\"daily_cap\":5,\"interval\":\"2h\",\"enabled\":false}"; [ "$code" = 200 ] || bad="$bad [valid save -> $code]"
  req GET integrations
  hn=$(python3 -c 'import json,sys
d = next(i for i in json.load(open(sys.argv[1]))["integrations"] if i["id"] == "hackernews")["settings"]
print(d["interval"], d["daily_cap"], d["lookback"], d["enabled"])' "$scratch/resp.json")
  last="unexpected:$bad; hackernews now: $hn"
  [ -z "$bad" ] && [ "$(file_hash)" != "$before" ] && [ "$hn" = '2h 5 1d False' ]
}
check 'out-of-bounds values, unknown fields, unknown integrations and a missing base are refused; a valid save of another integration is written' chk_bounds
chk_conflict() {
  local before
  before=$(file_hash)
  req PUT integrations/mock '{"base":"0000000000000000000000000000000000000000000000000000000000000000","enabled":false,"daily_cap":9}'
  last="status $code"
  [ "$code" = 409 ] && [ "$(file_hash)" = "$before" ]
}
check 'a save made against a stale file hash is refused (409) and writes nothing' chk_conflict
chk_test_refusals() {
  req POST integrations/mock/test '{}'; a=$code
  req POST integrations/websearch/test '{}'; b=$code; msg=$(resp_get error)
  req POST integrations/nope/test '{}'; c=$code
  last="Test of the disabled mock: $a; of websearch (no client yet): $b ($msg); unknown: $c; fixture requests: $(fx_count); queued rows: $(sql 'SELECT count(*) FROM tt.integration_test_requests')"
  [ "$a" = 409 ] && [ "$b" = 409 ] && [ "$c" = 404 ] && [ "$(fx_count)" = 0 ] && [ "$(sql 'SELECT count(*) FROM tt.integration_test_requests')" = 0 ]
}
check 'Test of a disabled integration, of one without a client in this build, and of an unknown id are refused and queue nothing' chk_test_refusals
chk_no_secret_leak() {
  req GET integrations
  last="status $code; mentions a key file name: $(grep -c 'int_nvd_key\|int_brave_key\|file://' "$scratch/resp.json"); nvd api_key field: $(python3 -c 'import json,sys
d = next(i for i in json.load(open(sys.argv[1]))["integrations"] if i["id"] == "nvd")
f = d["fields"][0]
print(sorted(f.keys()), f.get("secret"), "value" in f and f["value"])' "$scratch/resp.json")"
  [ "$code" = 200 ] && ! grep -q 'int_nvd_key\|int_brave_key\|file://' "$scratch/resp.json" && python3 -c 'import json,sys
d = json.load(open(sys.argv[1]))["integrations"]
nvd = next(i for i in d if i["id"] == "nvd")["fields"][0]
x = next(i for i in d if i["id"] == "x")["fields"][0]
sys.exit(0 if nvd["secret"]["set"] is True and nvd["value"] is None and x["secret"]["set"] is False else 1)' "$scratch/resp.json"
}
check 'GET /api/integrations reports a secret field only as set / not set: no value, no reference, no key file name' chk_no_secret_leak

# ── Scenario: enabled in the UI API; the cap stops the calls at N a day ───
# PUT enabling the mock with a cap of 3: the first pass takes the top three
# candidates in rank order and then no more calls go out, however many
# intervals pass (a one-minute interval is a second here).
scn_cap() {
  M_ENABLED=false M_CAP=50
  reset_state
  seed_items >/dev/null
  put_mock '{"enabled":true,"daily_cap":3,"interval":"1m","lookback":"7d","fields":{"endpoint":"http://mock.test/lookup"}}'
  cap_put=$code
  poll 40 fx_ge 3 || true
  sleep 8
  cap_calls=$(fx_sched)
  cap_state=$(state_calls)
  cap_first=$(fx_queries | head -n 3 | tr '\n' ' ')
}
scn_cap
chk_cap() { last="PUT $cap_put; requests $cap_calls (want 3); counted $cap_state; first three: $cap_first"; [ "$cap_put" = 200 ] && [ "$cap_calls" = 3 ] && [ "$cap_state" = 3 ]; }
check 'cap: enabled through the API with daily_cap 3, exactly 3 requests go out in 8+ seconds of intervals, and 3 are counted' chk_cap
chk_cap_order() { last="queries: $cap_first"; [ "$cap_first" = 'CVE-2031-2001 CVE-2031-2002 CVE-2031-2003 ' ]; }
check 'order: the candidates are taken KEV first, then highest CVSS, then newest (the oldest KEV item is first)' chk_cap_order
chk_saved_file() { grep -q 'enabled: true' "$TT_CONFIG" && grep -q 'daily_cap: 3' "$TT_CONFIG" && grep -q 'mock.test/lookup' "$TT_CONFIG"; }
check 'the save is in the config file (enabled, daily_cap, endpoint)' chk_saved_file
chk_get_state() { last="calls_today $(mock_get state.calls_today) of $(mock_get state.daily_cap)"; [ "$(mock_get state.calls_today)" = 3 ] && [ "$(mock_get state.daily_cap)" = 3 ]; }
check 'the page API reports calls today against the cap (3 of 3)' chk_get_state
leak_cap() { last="requests $cap_calls with a cap of 3"; [ "$cap_calls" -gt 3 ]; }

# The same through the file: enabled by a hand edit with a cap of 50, the first
# ten calls follow the ranked order, the one item older than the lookback is
# never asked about, and the day stops at exactly 50.
scn_file() {
  M_ENABLED=false M_CAP=50
  reset_state
  seed_items >/dev/null
  M_ENABLED=true M_CAP=50
  apply_config
  poll 60 fx_ge 50 || true
  sleep 6
  file_calls=$(fx_sched)
  file_state=$(state_calls)
  file_order=$(fx_queries | head -n 10 | diff - <(want_order) >/dev/null && echo ok || echo wrong)
  file_old=$(fx_queries | grep -c 'fx/old')
}
scn_file
chk_file_cap() { last="requests $file_calls (want 50); counted $file_state; ms: $(fx_log | awk '{printf "%s ", $1}' | head -c 300)"; [ "$file_calls" = 50 ] && [ "$file_state" = 50 ]; }
check 'file edit: enabled by hand with a cap of 50, exactly 50 requests go out and 50 are counted' chk_file_cap
chk_file_order() { last="first ten in rank order: $file_order"; [ "$file_order" = ok ]; }
check 'file edit: the first ten requests are the ten candidates in rank order' chk_file_order
chk_lookback() { last="requests about the item older than the lookback: $file_old"; [ "$file_old" = 0 ]; }
check 'lookback: the item older than 7 days is never looked up' chk_lookback
leak_lookback() { last="requests about the old item: $file_old"; [ "$file_old" -ge 1 ]; }

# Turning it off stops the calls within seconds.
scn_stop() {
  M_ENABLED=false M_CAP=50
  reset_state
  seed_items >/dev/null
  M_ENABLED=true M_CAP=100000
  apply_config
  poll 40 fx_ge 30 || true
  put_mock '{"enabled":false}'
  stop_put=$code
  sleep 2
  stop_a=$(fx_count)
  sleep 6
  stop_b=$(fx_count)
}
scn_stop
chk_stop() { last="PUT $stop_put; requests 2 s after turning it off: $stop_a; 6 s later: $stop_b"; [ "$stop_put" = 200 ] && [ "$stop_a" -ge 30 ] && [ "$stop_a" = "$stop_b" ]; }
check 'switching it off through the API stops the calls (none in the following 6 seconds)' chk_stop

# ── Scenario: Test is queued by web and run by the worker ─────────────────
scn_test() {
  M_ENABLED=false M_CAP=100
  reset_state
  put_mock '{"enabled":true,"daily_cap":100,"interval":"30d","fields":{"endpoint":"http://mock.test/lookup"}}'
  test_put=$code
  req GET integrations
  req POST integrations/mock/test '{}'
  test_code=$code
  test_status=$(resp_get status)
  req POST integrations/mock/test '{}'
  test_second=$code
  poll 30 has_test_result || true
  test_result=$(sql "SELECT coalesce(last_test_result,'') FROM tt.integration_state WHERE integration_id = 'mock'")
  test_hits=$(fx_tests)
  test_all=$(fx_count)
  test_calls=$(state_calls)
  test_pending=$(sql 'SELECT count(*) FROM tt.integration_test_requests')
  test_get=$(mock_get state.last_test_result)
}
scn_test
chk_test_ok() { last="PUT $test_put; Test $test_code ($test_status); result '$test_result'; mock hits $test_hits of $test_all; counted $test_calls; still queued $test_pending; page API '$test_get'"; [ "$test_put" = 200 ] && [ "$test_code" = 202 ] && [ "$test_status" = queued ] && [ "$test_result" = ok ] && [ "$test_hits" = 1 ] && [ "$test_all" = 1 ] && [ "$test_pending" = 0 ] && [ "$test_get" = ok ]; }
check 'Test: web queues it (202), the worker calls the mock once through the proxy and records ok; the queue is empty afterwards' chk_test_ok
chk_test_counted() { last="calls counted $test_calls"; [ "$test_calls" = 1 ]; }
check 'a test counts as one call against the daily cap' chk_test_counted
chk_test_rate() { last="second Test within the limit: $test_second"; [ "$test_second" = 429 ]; }
check 'a second Test of the same integration within a few seconds is refused (429)' chk_test_rate
leak_webtest() { last="Test answered '$test_status' by web; mock hits $test_hits; recorded result '$test_result'"; [ "$test_status" = "done" ] && [ "$test_hits" = 0 ]; }

# A failing provider: the result is a category, and nothing the server said.
scn_test_fail() {
  fx_ctl 'mode?v=status'
  sleep 6
  req POST integrations/mock/test '{}'
  poll 30 result_not ok || true
  fail_status=$(sql "SELECT coalesce(last_test_result,'') FROM tt.integration_state WHERE integration_id = 'mock'")
  fx_ctl 'mode?v=garbage'
  sleep 6
  req POST integrations/mock/test '{}'
  poll 30 result_not 'http_status: HTTP 500' || true
  fail_garbage=$(sql "SELECT coalesce(last_test_result,'') FROM tt.integration_state WHERE integration_id = 'mock'")
  fx_ctl 'mode?v=normal'
}
scn_test_fail
chk_fail_cat() { last="500 answer -> '$fail_status'; garbage answer -> '$fail_garbage'"; [ "$fail_status" = 'http_status: HTTP 500' ] && [ "$fail_garbage" = error ]; }
check 'a failing provider is reported as a category (http_status: HTTP 500; error), in the database and on the page API' chk_fail_cat
chk_fail_text() { last="stored results '$fail_status' / '$fail_garbage'"; [[ $fail_status != *SERVER-SAID-THIS* ]] && [[ $fail_garbage != *SERVER-SAID-THIS* ]]; }
check 'no word the server sent is stored in a test result' chk_fail_text
leak_errtext() { last="stored result '$fail_garbage'"; [[ $fail_garbage == *SERVER-SAID-THIS* ]]; }

# A test is held to the cap too: with no calls left it sends nothing.
scn_test_cap() {
  put_mock '{"daily_cap":0}'
  sleep 6
  before=$(fx_count)
  req POST integrations/mock/test '{}'
  sleep 6
  capt_result=$(sql "SELECT coalesce(last_test_result,'') FROM tt.integration_state WHERE integration_id = 'mock'")
  capt_after=$(fx_count)
  capt_before=$before
}
scn_test_cap
chk_test_cap() { last="result '$capt_result'; mock requests before $capt_before, after $capt_after"; [ "$capt_result" = cap_reached ] && [ "$capt_before" = "$capt_after" ]; }
check 'a Test with the daily cap used up sends nothing and records cap_reached (fail closed)' chk_test_cap

# ── Database: what web may do ─────────────────────────────────────────────
# The two checks below run inside a transaction that is rolled back, so the
# worker (which empties the queue every tick) never sees their rows.
chk_grants() {
  a=$(websql "UPDATE tt.integration_state SET calls_today = 0")
  b=$(websql "SELECT count(*) FROM tt.integration_test_requests")
  d=$(websql "DELETE FROM tt.integration_test_requests")
  c=$(sql "BEGIN; SET LOCAL ROLE tt_web; INSERT INTO tt.integration_test_requests (integration_id) VALUES ('grant-check'); RESET ROLE; SELECT 'rows=' || count(*) FROM tt.integration_test_requests; ROLLBACK")
  last="UPDATE state: $a | SELECT queue: $b | after web's INSERT: $c | DELETE queue: $d"
  [[ $a == *'permission denied'* ]] && [[ $b == *'permission denied'* ]] && [[ $c == *'rows=1'* ]] && [[ $d == *'permission denied'* ]]
}
check 'web can only insert into the test queue: no read, no delete, and no write to integration_state' chk_grants
chk_queue_bound() {
  out=$(sql "BEGIN; SET LOCAL ROLE tt_web;
INSERT INTO tt.integration_test_requests (integration_id) SELECT 'bound-' || g FROM generate_series(1, 100) g;
DO \$\$ BEGIN INSERT INTO tt.integration_test_requests (integration_id) VALUES ('bound-101'); RAISE NOTICE 'the 101st: accepted'; EXCEPTION WHEN check_violation THEN RAISE NOTICE 'the 101st: refused'; END \$\$;
RESET ROLE; SELECT 'rows after 100 and the 101st: ' || count(*) FROM tt.integration_test_requests;
SET LOCAL ROLE tt_worker; DELETE FROM tt.integration_test_requests WHERE integration_id = 'bound-1';
SET LOCAL ROLE tt_web; INSERT INTO tt.integration_test_requests (integration_id) VALUES ('bound-102');
RESET ROLE; SELECT 'rows after a delete and an insert: ' || count(*) FROM tt.integration_test_requests;
TRUNCATE tt.integration_test_requests;
SET LOCAL ROLE tt_web; INSERT INTO tt.integration_test_requests (integration_id) VALUES ('after-truncate');
RESET ROLE; SELECT 'rows after truncate and an insert: ' || count(*) FROM tt.integration_test_requests; ROLLBACK")
  last=$(printf '%s' "$out" | tr '\n' '|')
  [[ $out == *'the 101st: refused'* ]] && [[ $out == *'rows after 100 and the 101st: 100'* ]] && [[ $out == *'rows after a delete and an insert: 100'* ]] && [[ $out == *'rows after truncate and an insert: 1'* ]]
}
check 'the test queue holds at most 100 pending requests, however many ids web invents; the bound recovers after deletes and truncate' chk_queue_bound
chk_audit() {
  n=$(sql "SELECT count(*) FROM tt.audit_log WHERE action IN ('integration.update', 'integration.test')")
  leak=$(sql "SELECT count(*) FROM tt.audit_log WHERE action LIKE 'integration.%' AND (target LIKE '%mock.test%' OR target LIKE '%op://%' OR coalesce(detail_json::text, '') LIKE '%mock.test%')")
  last="audit rows $n; rows with a value in them: $leak"
  [ "$n" -ge 4 ] && [ "$leak" = 0 ]
}
check 'every save and test is in the audit log by integration id, with no value in it' chk_audit

# ── Browser ───────────────────────────────────────────────────────────────
# A clean file and no items: the browser run drives the mock from the page.
M_ENABLED=false M_CAP=50
reset_state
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
if (cd "$repo_root/web" && npx playwright test --config e2e/integrations.config.ts) >"$scratch/integrations.log" 2>&1; then browser_status=0; else browser_status=1; fi
while IFS= read -r line; do
  case "$line" in
    PASS\ *) pass "${line#PASS }" ;;
    FAIL\ *) fail "${line#FAIL }" ;;
    "     "*) printf '%s\n' "$line" | redact ;;
  esac
done <"$scratch/integrations.log"
if [ "$browser_status" -ne 0 ] && ! grep -q '^FAIL ' "$scratch/integrations.log"; then fail 'browser proof runner'; redact <"$scratch/integrations.log" | tail -n 30; fi
if validate_config; then pass 'the config file written by the UI still validates (e2e build)'; else fail 'the config file written by the UI still validates (e2e build)'; redact <"$scratch/validate.log" | head -n 10; fi
if grep -q 'int_brave_key' "$TT_CONFIG" && grep -q 'provider: tavily' "$TT_CONFIG"; then pass 'the UI save kept the Brave reference in the file while the provider was switched'; else fail 'the UI save kept the Brave reference'; fi

# The worker never printed a key file name or a reference as part of an integration call.
chk_logs_clean() {
  n=$(docker logs "$(cid worker)" 2>&1 | grep -c 'int_nvd_key\|int_brave_key')
  m=$(docker logs "$(cid web)" 2>&1 | grep -c 'int_nvd_key\|int_brave_key')
  last="worker log lines naming a key file: $n; web: $m"
  [ "$n" = 0 ] && [ "$m" = 0 ]
}
check 'neither the worker nor web logged a key file name or reference during the run' chk_logs_clean

if [ -n "${INTEGRATIONS_E2E_SKIP_NEG:-}" ]; then echo "negative proofs skipped (INTEGRATIONS_E2E_SKIP_NEG is set; a full run never sets it)"; [ "$failed" -eq 0 ]; exit; fi

# ── Negative proofs: the same checks against deliberately broken builds ───
new_session() {
  TT_UI_SESSION=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
  export TT_UI_SESSION
  sql "INSERT INTO tt.sessions (id_hash, user_id, expires_at, reauth_at) SELECT sha256(convert_to('$TT_UI_SESSION', 'UTF8')), id, now() + interval '3 hours', now() FROM tt.users WHERE username='e2e'" >/dev/null
}
swap_break() { # FAULT: web and the worker on the broken image with the fault switched on
  new_session
  export TT_SRC_IMAGE="$project-broken:local" TT_E2E_BREAK="$1"
  if ! { "${compose[@]}" up -d --no-deps --force-recreate web worker && "$repo_root/scripts/unlock.sh"; } >"$scratch/swap.log" 2>&1; then
    fail "start the broken build ($1)"; redact <"$scratch/swap.log" | tail -n 20; return 1
  fi
  if ! poll 90 all_healthy; then fail "the broken build ($1) did not become healthy"; return 1; fi
  poll 20 check_session || { fail "the broken build ($1) rejected the seeded session"; return 1; }
  CSRF=$(csrf_token)
  poll 60 bash -c 'docker logs "$0" 2>&1 | grep -q "integrations started"' "$(cid worker)" || { fail "the broken worker ($1) did not start"; return 1; }
}
swap_normal() {
  unset TT_SRC_IMAGE TT_E2E_BREAK
  new_session
  "${compose[@]}" up -d --no-deps --force-recreate web worker >"$scratch/swap.log" 2>&1 && "$repo_root/scripts/unlock.sh" >>"$scratch/swap.log" 2>&1
  poll 90 all_healthy
  CSRF=$(csrf_token)
}
# expect_leak FAULT LABEL SCENARIO LEAK-CHECK: the broken build must show the forbidden behaviour.
expect_leak() {
  local fault=$1 label=$2 scenario=$3 leak=$4
  neg_ran=$((neg_ran + 1))
  last=
  if ! swap_break "$fault"; then return; fi
  "$scenario"
  if "$leak"; then pass "negative: $label"; else fail "negative: $label (the broken build did not do the forbidden thing)"; fi
  M_ENABLED=false M_CAP=50
  apply_config
}
echo "negative: building the deliberately broken image"
if docker build -q --build-arg GO_TAGS="e2e brokensrc" -t "$project-broken:local" "$repo_root" >"$scratch/nb.log" 2>&1; then pass 'build the deliberately broken image'; else fail 'build the deliberately broken image'; redact <"$scratch/nb.log" | tail -n 20; exit 1; fi

scn_off_broken() {
  M_ENABLED=false M_CAP=50
  reset_state
  seed_items >/dev/null
  sleep 9
  off_calls=$(fx_count)
  off_rows=$(sql "SELECT count(*) FROM tt.integration_state WHERE integration_id = 'mock'")
}
leak_disabled() { last="requests to the mock while switched off: $off_calls"; [ "$off_calls" -ge 1 ]; }
scn_secret_broken() {
  local before h
  before=$(file_hash)
  req GET integrations; h=$(resp_get hash)
  req PUT integrations/nvd "{\"base\":\"$h\",\"fields\":{\"api_key\":\"op://Evil/Item/api_key\"}}"
  sec_code=$code
  sec_file=$(grep -c Evil "$TT_CONFIG")
}
leak_secret() { last="PUT of a secret field: $sec_code; the file now names it: $sec_file"; [ "$sec_code" = 200 ] && [ "$sec_file" -ge 1 ]; }
scn_csrf_broken() {
  local h
  req GET integrations; h=$(resp_get hash)
  req_nocsrf PUT integrations/hackernews "{\"base\":\"$h\",\"daily_cap\":77}"
  csrf_code=$code
}
leak_csrf() { last="PUT without the CSRF header: $csrf_code"; [ "$csrf_code" = 200 ] && grep -q 'daily_cap: 77' "$TT_CONFIG"; }
scn_conflict_broken() {
  req PUT integrations/hackernews '{"base":"0000000000000000000000000000000000000000000000000000000000000000","daily_cap":78}'
  conf_code=$code
}
leak_conflict() { last="PUT against a stale hash: $conf_code"; [ "$conf_code" = 200 ] && grep -q 'daily_cap: 78' "$TT_CONFIG"; }
scn_webtest_broken() {
  M_ENABLED=false M_CAP=100
  reset_state
  put_mock '{"enabled":true,"daily_cap":100,"interval":"30d","fields":{"endpoint":"http://mock.test/lookup"}}'
  req POST integrations/mock/test '{}'
  test_status=$(resp_get status)
  sleep 6
  test_hits=$(fx_tests)
  test_result=$(sql "SELECT coalesce(last_test_result,'') FROM tt.integration_state WHERE integration_id = 'mock'")
}
scn_errtext_broken() {
  M_ENABLED=false M_CAP=100
  reset_state
  put_mock '{"enabled":true,"daily_cap":100,"interval":"30d","fields":{"endpoint":"http://mock.test/lookup"}}'
  fx_ctl 'mode?v=garbage'
  req POST integrations/mock/test '{}'
  poll 30 has_test_result || true
  fail_garbage=$(sql "SELECT coalesce(last_test_result,'') FROM tt.integration_state WHERE integration_id = 'mock'")
  fx_ctl 'mode?v=normal'
}
expect_leak int-nocap 'with the cap ignored a cap of 3 lets more than 3 requests go out' scn_cap leak_cap
expect_leak int-disabled 'with the toggle ignored a switched-off integration still calls the mock' scn_off_broken leak_disabled
expect_leak int-putsecret 'with the secret refusal removed a settings save writes a secret field into the file' scn_secret_broken leak_secret
expect_leak int-webtest 'with the test run in web it answers at once, no request is queued and the mock is never called' scn_webtest_broken leak_webtest
expect_leak int-errtext 'with the error text kept a test result stores the words the server sent' scn_errtext_broken leak_errtext
expect_leak int-csrf 'with the CSRF check skipped a save without the header is accepted' scn_csrf_broken leak_csrf
expect_leak int-noconflict 'with the conflict check skipped a save against a stale file hash is accepted' scn_conflict_broken leak_conflict
expect_leak int-nolookback 'with the lookback ignored the item older than the window is looked up' scn_file leak_lookback
printf 'negative proofs executed: %s (expected %s)\n' "$neg_ran" "$neg_expected"
if [ "$neg_ran" -eq "$neg_expected" ]; then pass "every negative proof ran ($neg_ran of $neg_expected)"; else fail "negative proofs executed: $neg_ran, expected $neg_expected"; fi
swap_normal || fail 'restart the real build'

[ "$failed" -eq 0 ]
