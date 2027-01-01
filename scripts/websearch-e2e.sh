#!/usr/bin/env bash
# End-to-end proof for web search (design §10; card #29): the chosen provider
# (Brave, Tavily, Exa or SerpAPI) is asked about the newest items, what it finds
# is stored in tt.discussions with platform "web", and the item page shows it.
# The four providers are fake hosts of one fixture (wildcard DNS on a
# public-range address, plain http, reached only through the egress proxy), so
# the suite needs no internet and no key: the keys are made up for the run.
#
# Proven: a lookup returns and stores results for a known CVE with each
# provider; each key reaches only its own provider's host, in that provider's
# header or query value; switching the provider keeps the other saved key
# references; off or incomplete makes zero requests (proxy log included); the
# daily cap stops requests; redirects are not followed; oversized, garbage and
# non-http(s) results are not stored; hostile titles and snippets are plain
# text and are rendered as text; 401/403 are a credential problem; a 429 pauses
# the provider; a SerpAPI request that fails on the network stores and logs no
# key; no key is in a log, the database, the audit log, the config file or what
# the API answers; the Test button makes one counted search; zero CSP
# violations in the browser.
#
# Isolation, time compression, redaction and cleanup follow discussion-e2e.sh.
# Negative proofs: one image is built with the e2e and brokensrc tags; five
# faults are switched on one at a time (TT_E2E_BREAK) and the matching check
# must show the forbidden behaviour each time.
#
# Needs bash, Docker with Compose, Go, Node/npm, Python 3, curl, openssl.
# TT_UI_BROWSER_DOCKER=1 uses a disposable pinned Chromium container instead of
# a native one. WEBSEARCH_E2E_SKIP_NEG skips the negative proofs (quick local
# runs only).
set -uo pipefail
repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-websearch-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-websearch-e2e.XXXXXX") || exit 1
export BUILDX_CONFIG="$scratch/buildx"
export npm_config_cache="${npm_config_cache:-$scratch/npm-cache}"
export PLAYWRIGHT_BROWSERS_PATH="${PLAYWRIGHT_BROWSERS_PATH:-$scratch/browsers}"
passed=0
failed=0
neg_ran=0
neg_expected=5 # the number of expect_leak calls below; update it with the list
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

cat >"$scratch/compose.websearch.yaml" <<YAML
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
    # The proxy checks the config file with ttconfigcheck (the e2e build, as the
    # other suites use it).
    build:
      args:
        CHECK_TAGS: e2e
    dns: [$pub_ip]
    networks:
      pub: {}
  fixture:
    image: $project:local
    command: ["websearch-fixture", "$pub_ip"]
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
export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="$repo_root/compose.yaml:$scratch/compose.websearch.yaml"
compose=(docker compose -p "$project" --project-directory "$repo_root" -f "$repo_root/compose.yaml" -f "$scratch/compose.websearch.yaml")
printf 'server:\n  bind_addr: 127.0.0.1\n  hostname: localhost\n  port: %s\n' "$TT_PORT" >"$TT_CONFIG"
if (umask 077 && env TT_SECRETS_PROVIDER=file "$repo_root/scripts/init.sh" >"$scratch/init.log" 2>&1); then pass 'generate isolated startup secrets'; else fail 'generate isolated startup secrets'; redact <"$scratch/init.log" | tail -n 20; exit 1; fi
chmod -R a+rwX "$scratch/config"
# One key per provider, with the prefix the fixture knows it by. No value is
# ever printed: the suite only searches the logs and the database for them.
brave_key="BRKEY-$(openssl rand -hex 16)"
tavily_key="TVKEY-$(openssl rand -hex 16)"
exa_key="EXKEY-$(openssl rand -hex 16)"
serp_key="SPKEY-$(openssl rand -hex 16)"
printf '%s' "$brave_key" >"$scratch/secrets/web_brave"
printf '%s' "$tavily_key" >"$scratch/secrets/web_tavily"
printf '%s' "$exa_key" >"$scratch/secrets/web_exa"
printf '%s' "$serp_key" >"$scratch/secrets/web_serpapi"
chmod 0600 "$scratch"/secrets/web_*
cp "$TT_CONFIG" "$scratch/init.yaml"
if grep -Eq '^(sources|integrations):' "$scratch/init.yaml"; then fail 'the base config must not set sources or integrations (the suite appends them)'; exit 1; fi

# The settings apply_config writes. KEY=0 leaves out the chosen provider's key
# (an incomplete integration).
E_WEB=false PROVIDER=brave CAP=200 INTERVAL=1m LOOKBACK=7d KEY=1
apply_config() {
  local p
  {
    cat "$scratch/init.yaml"
    printf 'integrations:\n  websearch:\n    enabled: %s\n    provider: %s\n    interval: %s\n    daily_cap: %s\n    lookback: %s\n' "$E_WEB" "$PROVIDER" "$INTERVAL" "$CAP" "$LOOKBACK"
    for p in brave tavily exa serpapi; do
      if [ "$KEY" = 0 ] && [ "$p" = "$PROVIDER" ]; then continue; fi
      printf '    %s:\n      api_key: file:///run/secrets/web_%s\n' "$p" "$p"
    done
  } >"$scratch/config/.new" && chmod 0644 "$scratch/config/.new" && mv "$scratch/config/.new" "$TT_CONFIG"
}
# The first config names every secret file (the integration is off), so unlock
# delivers all four keys.
apply_config
validate_config() { (cd "$repo_root" && go run -tags e2e ./cmd/threattracker config validate >/dev/null 2>"$scratch/validate.log"); }
if validate_config; then pass 'the starting config is valid (e2e build)'; else fail 'the starting config is valid (e2e build)'; redact <"$scratch/validate.log" | head -n 10; exit 1; fi

stack_up=1
echo "build: image, postgres and proxy (several minutes the first time)"
if "${compose[@]}" build >"$scratch/build.log" 2>&1; then pass 'build the e2e-tagged image and the proxy'; else fail 'build the e2e-tagged image and the proxy'; redact <"$scratch/build.log" | tail -n 40; exit 1; fi
if "$repo_root/scripts/unlock.sh" >"$scratch/unlock.log" 2>&1; then pass 'start and unlock the stack'; else fail 'start and unlock the stack'; redact <"$scratch/unlock.log" | tail -n 40; "${compose[@]}" logs --no-color --tail=40 2>&1 | redact; exit 1; fi
if "${compose[@]}" up -d --no-deps fixture >"$scratch/fixture.log" 2>&1; then pass 'start the fixture (the four search providers and DNS on a public-range address)'; else fail 'start the fixture'; redact <"$scratch/fixture.log"; exit 1; fi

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
# The fixture's log: "ms host method auth status query", one line per request.
fx_log() { ctl "http://127.0.0.1:$ctl_port/ctl/log"; }
fx_count() { fx_log | grep -c .; }
fx_host() { fx_log | awk -v h="$1" '$2 == h' | wc -l | tr -d ' '; }                   # requests to a host
fx_hosts() { fx_log | awk -v h="$1" -v m="${2:-GET}" '$2 == h && $3 == m' | wc -l | tr -d ' '; } # of one method
fx_authed() { fx_log | awk -v h="$1" '$2 == h && $4 == 1' | wc -l | tr -d ' '; }       # with an Authorization header
fx_ctl() { ctl "http://127.0.0.1:$ctl_port/ctl/$1" >/dev/null; }
fx_issued() { ctl "http://127.0.0.1:$ctl_port/ctl/issued"; }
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
# settle: web and the worker have read the file as it is now (the watcher polls every 2 s).
settle() {
  local want
  want=$(file_hash)
  poll 30 bash -c "curl -sk --noproxy '*' -H 'Cookie: __Host-tt_session=$TT_UI_SESSION' $TT_UI_URL/api/integrations | grep -q '\"hash\":\"$want\"'" || true
  sleep 4
}
# reset_state: the base config with the current settings, no items, no discussions, no state, a clean fixture.
reset_state() {
  apply_config
  settle
  sql 'TRUNCATE tt.items, tt.cves, tt.discussions, tt.integration_state, tt.integration_test_requests CASCADE' >/dev/null
  fx_reset
}
# Wait out the last two minutes before UTC midnight: the cap counts UTC days.
avoid_midnight() {
  local left
  left=$((86400 - $(date -u +%s) % 86400))
  if [ "$left" -lt 150 ]; then echo "waiting $((left + 5)) s for UTC midnight to pass"; sleep $((left + 5)); fi
}


# ── Helpers ───────────────────────────────────────────────────────────────
defaults() { E_WEB=false PROVIDER=brave CAP=200 INTERVAL=1m LOOKBACK=7d KEY=1; }
state_calls() { sql "SELECT coalesce((SELECT calls_today FROM tt.integration_state WHERE integration_id = 'websearch'), 0)"; }
state_error() { sql "SELECT coalesce((SELECT last_error FROM tt.integration_state WHERE integration_id = 'websearch'), '')"; }
web_rows() { sql "SELECT count(*) FROM tt.discussions WHERE platform = 'web'"; }
mode() { fx_ctl "mode?v=$1"; }
begin() { defaults; reset_state; seed >/dev/null; }
begin_empty() { defaults; reset_state; }
host_of() { printf '%s.test' "$1"; }
proxy_log() { docker logs "$(cid egress-proxy)" 2>&1 | redact; }
# Lines of the proxy log that name a provider host (or the redirect target).
proxy_hits() { proxy_log | grep -cE '(brave|tavily|exa|serpapi|leak)\.test'; }
# Items: item "a" mentions a KEV CVE the fixture has posts for, "c" a CVE it has
# none for, and nine plain items give the cap something to count. Ranking is KEV
# first, then CVSS, then newest: a, c, n1 ... n9.
seed() {
  wsql "BEGIN;
INSERT INTO tt.cves (cve_id, cvss_v3, kev) VALUES ('CVE-2031-3001', 9.8, true), ('CVE-2031-3009', 5.0, false);
WITH fx(label, h, title) AS (VALUES
  ('a', 2, 'Fixture critical item'), ('c', 3, 'Item without discussion'),
  ('n1', 4, 'Plain 1'), ('n2', 5, 'Plain 2'), ('n3', 6, 'Plain 3'), ('n4', 7, 'Plain 4'), ('n5', 8, 'Plain 5'),
  ('n6', 9, 'Plain 6'), ('n7', 10, 'Plain 7'), ('n8', 11, 'Plain 8'), ('n9', 12, 'Plain 9'))
INSERT INTO tt.items (source_id, canonical_url, url_hash, content_hash, title, title_norm, published_at, fetched_at, extracted_version)
  SELECT 'fx-disc', 'http://fx/' || label, sha256(convert_to('u' || label, 'UTF8')), sha256(convert_to('c' || label, 'UTF8')), title, lower(title),
         now() - h * interval '1 hour', now() - h * interval '1 hour', 1 FROM fx;
INSERT INTO tt.item_cves (item_id, item_fetched_at, cve_id)
  SELECT i.id, i.fetched_at, c.id FROM (VALUES ('a','CVE-2031-3001'), ('c','CVE-2031-3009')) l(label, cve)
    JOIN tt.items i ON i.canonical_url = 'http://fx/' || l.label JOIN tt.cves c ON c.cve_id = l.cve;
COMMIT;" >"$scratch/seed.log" 2>&1 && [ "$(sql 'SELECT count(*) FROM tt.items')" = 11 ]
}
item_id() { sql "SELECT id FROM tt.items WHERE canonical_url = 'http://fx/$1'"; }

# Logs of containers that are about to be replaced are kept in the scratch
# directory (never shown) so the secret scan at the end covers them too.
snap_logs() {
  local c l
  for c in worker web egress-proxy; do
    l=$(docker logs "$(cid "$c")" 2>&1)
    printf '%s\n' "$l" >>"$scratch/$c.all"
  done
}
# stage_refs: unlock delivers the secret files the config names at that moment,
# so every restart first writes a config that names all four (integration off).
stage_refs() { defaults; apply_config; }
swap_normal() {
  unset TT_SRC_IMAGE TT_E2E_BREAK
  stage_refs
  new_session
  "${compose[@]}" up -d --no-deps --force-recreate web worker >"$scratch/swap.log" 2>&1 && "$repo_root/scripts/unlock.sh" >>"$scratch/swap.log" 2>&1
  poll 90 all_healthy
  CSRF=$(csrf_token)
}
new_session() {
  TT_UI_SESSION=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
  export TT_UI_SESSION
  sql "INSERT INTO tt.sessions (id_hash, user_id, expires_at, reauth_at) SELECT sha256(convert_to('$TT_UI_SESSION', 'UTF8')), id, now() + interval '3 hours', now() FROM tt.users WHERE username='e2e'" >/dev/null
}
fresh_worker() { # the worker (and web) restarted: no cached Reddit token or Bluesky session
  snap_logs
  swap_normal && poll 60 bash -c 'docker logs "$0" 2>&1 | grep -q "integrations started"' "$(cid worker)"
}

swap_break() { # FAULT: web and the worker on the broken image with the fault switched on
  stage_refs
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
# expect_leak FAULT LABEL SCENARIO LEAK-CHECK: the broken build must show the forbidden behaviour.
expect_leak() {
  local fault=$1 label=$2 scenario=$3 leak=$4
  neg_ran=$((neg_ran + 1))
  last=
  if ! swap_break "$fault"; then return; fi
  "$scenario"
  if "$leak"; then pass "negative: $label"; else fail "negative: $label (the broken build did not do the forbidden thing)"; fi
  defaults
  apply_config
}

# ── Off, or incomplete, makes zero requests ───────────────────────────────
avoid_midnight
defaults
reset_state
if seed; then pass 'seed 11 items: one with a KEV CVE the fixture knows, one with another CVE, nine plain'; else fail 'seed the items'; redact <"$scratch/seed.log" | tail -n 8; exit 1; fi
scn_off() {
  sleep 9
  off_calls=$(fx_count)
  off_proxy=$(proxy_hits)
  off_rows=$(sql "SELECT count(*) FROM tt.integration_state")
}
scn_off
chk_off() { last="fixture requests $off_calls; proxy log lines naming a provider $off_proxy; state rows $off_rows"; [ "$off_calls" = 0 ] && [ "$off_proxy" = 0 ] && [ "$off_rows" = 0 ]; }
check 'off (every key saved, candidates waiting): zero requests in the fixture and the proxy log, no state row' chk_off
leak_disabled() { last="requests while switched off: $off_calls"; [ "$off_calls" -ge 1 ]; }
scn_incomplete() {
  E_WEB=true KEY=0
  apply_config
  sleep 9
  inc_calls=$(fx_count)
  req GET integrations
  inc_code=$code
  defaults
  apply_config
  settle
}
scn_incomplete
chk_incomplete() { last="requests $inc_calls; GET /api/integrations while the file is invalid $inc_code"; [ "$inc_calls" = 0 ] && [ "$inc_code" = 409 ]; }
check 'on without the chosen provider key (a hand edit the validator refuses): zero requests' chk_incomplete

# ── Each provider: a lookup returns results, the key stays on its host ─────
# want_line PROVIDER: the only key place and parameters a request may show.
want_keys() {
  case "$1" in
    brave) echo 'header.X-Subscription-Token:BRKEY' ;;
    tavily) echo 'header.Authorization:TVKEY' ;;
    exa) echo 'header.X-Api-Key:EXKEY' ;;
    serpapi) echo 'query.api_key:SPKEY' ;;
  esac
}
want_method() { case "$1" in brave | serpapi) echo GET ;; *) echo POST ;; esac; }
want_params() {
  case "$1" in
    brave) echo 'count=10' ;;
    tavily) echo 'max_results=10,search_depth=basic' ;;
    exa) echo 'numResults=10' ;;
    serpapi) echo 'num=10,engine=google' ;;
  esac
}
# cve_answered PROVIDER N: the fixture CVE was searched N times and a later
# request went out. A pass stores one candidate's answer before it searches the
# next one, so the Nth answer is then in the database.
cve_answered() { fx_log | awk -v h="$(host_of "$1")" -v want="$2" 'n >= want { later = 1 } $2 == h && $7 == "CVE-2031-3001" { n++ } END { exit !later }'; }
scn_provider() { # PROVIDER
  begin
  E_WEB=true PROVIDER=$1
  apply_config
  # Two answers: the same results again must not add rows. Without the second
  # one nothing is proved, so a timeout fails the check.
  p_done=0
  poll 40 cve_answered "$1" 2 && p_done=1
  p_rows=$(web_rows)
  # One copy of the log for all the counts: requests keep arriving.
  local log
  log=$(fx_log)
  p_total=$(grep -c . <<<"$log")
  p_good=$(awk -v h="$(host_of "$1")" -v m="$(want_method "$1")" -v k="$(want_keys "$1")" -v p="$(want_params "$1")" '$2 == h && $3 == m && $4 == 200 && $5 == k && $6 == p' <<<"$log" | wc -l | tr -d ' ')
  p_first=$(head -n 1 <<<"$log" | cut -d' ' -f7-)
  p_fields=$(sql "SELECT count(*) FROM tt.discussions WHERE platform = 'web' AND group_key = 'CVE-2031-3001' AND url ~ '^http://' AND title <> '' AND snippet <> '' AND title !~ '[<>]' AND snippet !~ '[<>]'")
  p_dated=$(sql "SELECT count(*) FROM tt.discussions WHERE platform = 'web' AND posted_at BETWEEN now() - interval '4 days' AND now()")
}
for prov in brave tavily exa serpapi; do
  scn_provider "$prov"
  chk_p() { last="second answer seen in time: $p_done; rows $p_rows (complete $p_fields, dated $p_dated); requests $p_total, of them correct $p_good; first query: $p_first"; [ "$p_done" = 1 ] && [ "$p_rows" = 2 ] && [ "$p_fields" = 2 ] && [ "$p_dated" = 1 ] && [ "$p_total" -ge 3 ] && [ "$p_good" = "$p_total" ] && [ "$p_first" = 'CVE-2031-3001' ]; }
  check "$prov: a lookup stores the two results for the known CVE (title, snippet, date, no markup, no duplicates); every request went to $prov.test only, with only its own key in its own place and the documented parameters, the KEV item first" chk_p
done

# ── Read side: item detail and counts ─────────────────────────────────────
scn_provider brave
item_a=$(item_id a)
item_c=$(item_id c)
chk_item() {
  req GET "items/$item_a"
  last="status $code"
  [ "$code" = 200 ] || return 1
  python3 -c 'import json,sys
d = json.load(open(sys.argv[1]))["discussions"]
assert [p["platform"] for p in d] == ["web"], d
w = d[0]
assert w["enabled"] and w["count"] == 2 and w["last_checked"], w
assert [x["host"] for x in w["posts"]] == ["news.example.test", "blog.example.test"], w
assert all(x["score"] is None and x["snippet"] and x["title"] for x in w["posts"]), w
' "$scratch/resp.json" 2>"$scratch/py.err" || { last="$last; $(head -c 300 "$scratch/py.err")"; return 1; }
}
check 'item detail: a Web section with the count, the results in the provider order with host, title and snippet, and when it was last checked' chk_item
chk_item_c() {
  req GET "items/$item_c"
  python3 -c 'import json,sys
d = json.load(open(sys.argv[1]))["discussions"]
assert len(d) == 1 and d[0]["count"] == 0 and d[0]["posts"] == [] and d[0]["last_checked"], d' "$scratch/resp.json" 2>"$scratch/py.err" || { last=$(head -c 300 "$scratch/py.err"); return 1; }
}
check 'item detail: an item with no results shows Web with 0 and when it was last checked' chk_item_c
chk_wd() {
  code=$(curl -sk --noproxy '*' --max-time 20 -o "$scratch/resp.json" -w '%{http_code}' -H "Cookie: $(jar)" -H 'X-TT-Passive: 1' "$TT_UI_URL/api/widgets/most-discussed?window=7d")
  last="status $code; $(head -c 200 "$scratch/resp.json")"
  python3 -c 'import json,sys
d = json.load(open(sys.argv[1]))["items"]
assert len(d) == 1 and d[0]["id"] == int(sys.argv[2]) and d[0]["discussions"] == 2 and d[0]["platforms"] == 1, d' "$scratch/resp.json" "$item_a" 2>"$scratch/py.err"
}
check 'most discussed counts web results like the posts of any platform' chk_wd

# ── Browser ───────────────────────────────────────────────────────────────
export TT_WEB_ITEM="$item_a"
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
browser() { # MODE
  export TT_WEB_MODE=$1
  local status=0 line
  (cd "$repo_root/web" && npx playwright test --config e2e/websearch.config.ts) >"$scratch/websearch.log" 2>&1 || status=1
  while IFS= read -r line; do
    case "$line" in
      PASS\ *) pass "${line#PASS }" ;;
      FAIL\ *) fail "${line#FAIL }" ;;
      "     "*) printf '%s\n' "$line" | redact ;;
    esac
  done <"$scratch/websearch.log"
  if [ "$status" -ne 0 ] && ! grep -q '^FAIL ' "$scratch/websearch.log"; then fail 'browser proof runner'; redact <"$scratch/websearch.log" | tail -n 30; fi
}
browser normal

# ── Test button ───────────────────────────────────────────────────────────
scn_test() { # PROVIDER
  begin_empty
  E_WEB=true PROVIDER=$1
  apply_config
  settle
  fx_reset
  sql 'DELETE FROM tt.integration_state' >/dev/null
  req POST integrations/websearch/test '{}'
  t_code=$code
  tested() { [ -n "$(sql "SELECT last_test_result FROM tt.integration_state WHERE integration_id = 'websearch'")" ]; }
  poll 45 tested || true
  sleep 2
  t_result=$(sql "SELECT coalesce(last_test_result, '') || ' calls=' || calls_today FROM tt.integration_state WHERE integration_id = 'websearch'")
  t_log=$(fx_log | awk '{print $2, $4, $5, $7}')
}
for prov in brave tavily exa serpapi; do
  scn_test "$prov"
  chk_t() { last="queued $t_code; result $t_result; requests: $t_log"; [ "$t_result" = 'ok calls=1' ] && [ "$t_log" = "$prov.test 200 $(want_keys "$prov") CVE-2021-44228" ]; }
  check "Test ($prov): one search for the fixed CVE through $prov, counted once against the cap" chk_t
done

# ── Switching the provider keeps the other saved key references ────────────
key_refs() { grep -cE 'api_key: "?file:///run/secrets/web_(brave|tavily|exa|serpapi)' "$TT_CONFIG"; }
config_hash() { req GET integrations; resp_get hash; }
scn_switch() {
  begin
  E_WEB=true PROVIDER=brave CAP=5000 # passes keep running through all the switches
  apply_config
  settle
  sw_before=$(key_refs)
  sw_codes=
  local p
  for p in tavily serpapi exa; do
    req PUT integrations/websearch "{\"base\":\"$(config_hash)\",\"provider\":\"$p\"}"
    sw_codes="$sw_codes $p:$code:$(key_refs)"
    sleep 8 # the worker has read the file, and a pass for the old provider has stopped
    fx_reset
    asked() { [ "$(fx_count)" -gt 0 ]; }
    poll 20 asked || true
    sleep 2
    sw_codes="$sw_codes:$(fx_log | awk '{print $2}' | sort -u | tr '\n' '+')"
  done
}
scn_switch
chk_switch() { last="key refs before $sw_before; after each switch provider:status:refs:hosts asked =$sw_codes"; [ "$sw_before" = 4 ] && [ "$sw_codes" = ' tavily:200:4:tavily.test+ serpapi:200:4:serpapi.test+ exa:200:4:exa.test+' ]; }
check 'switching the provider through the API keeps all four saved key references, and from then on only the new provider is asked' chk_switch

# ── Daily cap ─────────────────────────────────────────────────────────────
scn_cap() {
  begin
  E_WEB=true CAP=6
  apply_config
  sleep 12
  cap_n=$(fx_count)
  cap_state=$(state_calls)
}
scn_cap
chk_cap() { last="requests $cap_n; counted $cap_state"; [ "$cap_n" = 6 ] && [ "$cap_state" = 6 ]; }
check 'daily cap 6 with 11 candidates and many intervals: exactly 6 requests, 6 counted' chk_cap
leak_cap() { last="requests with a cap of 6: $cap_n"; [ "$cap_n" -gt 6 ]; }

# ── Failures: redirect, credential refused, rate limit ────────────────────
scn_fail() { # MODE PROVIDER
  begin
  mode "$1"
  E_WEB=true PROVIDER=$2
  apply_config
  sleep 8
  f_n=$(fx_log | awk -v h="$(host_of "$2")" '$2 == h' | wc -l | tr -d ' ')
  f_leak=$(fx_log | awk '$2 == "leak.test"' | wc -l | tr -d ' ')
  f_rows=$(web_rows)
  f_err=$(state_error)
  mode normal
}
chk_redirect() { last="requests $f_n; reached the redirect target $f_leak; rows $f_rows; error: $f_err"; [ "$f_n" -ge 1 ] && [ "$f_leak" = 0 ] && [ "$f_rows" = 0 ] && [ -n "$f_err" ]; }
for prov in brave tavily exa serpapi; do
  scn_fail redirect "$prov"
  check "$prov: a redirect is not followed (nothing reaches its target), nothing stored, the failure recorded" chk_redirect
done
leak_redirect() { last="requests that reached the redirect target: $f_leak"; [ "$f_leak" -ge 1 ]; }
scn_redirect_broken() { scn_fail redirect brave; }
chk_auth() { last="requests $f_n; error: $f_err"; [ "$f_err" = 'auth: the service refused the credentials' ]; }
scn_fail unauth tavily
check 'a 401 is recorded as refused credentials, with none of the answer' chk_auth
scn_fail forbidden serpapi
check 'a 403 is recorded as refused credentials, with none of the answer' chk_auth
scn_fail rate exa
chk_rate() { last="requests $f_n; counted $(state_calls); error: $f_err"; [ "$f_n" = 1 ] && [[ $f_err == 'rate_limited:'* || $f_err == 'http_status: HTTP 429' ]]; }
check 'a 429 with Retry-After pauses the provider: one request in 8 s of one-second intervals' chk_rate
# The pause is per provider: the next one is asked at once.
scn_fail normal brave
chk_after_rate() { last="brave requests after exa was paused: $f_n; rows $f_rows"; [ "$f_n" -ge 1 ] && [ "$f_rows" = 2 ]; }
check 'the pause of one provider does not hold up another after a switch' chk_after_rate

# ── A SerpAPI request that fails on the network ───────────────────────────
# drop_pass: SerpAPI answers by dropping the connection; wait (bounded, still
# in drop mode) until the worker has recorded the failure, which on a slow
# runner can come after any fixed wait. A pass of the scenario before can
# still be running and write its own error after begin's reset, so the error
# is cleared once SerpAPI has been called (passes run one after another, so
# that earlier pass has ended by then) and only an error written after that
# counts.
serp_calls() { fx_log | awk -v h="$(host_of serpapi)" '$2 == h' | wc -l | tr -d ' '; }
drop_pass() {
  begin
  mode drop
  E_WEB=true PROVIDER=serpapi
  apply_config
  serp_called() { [ "$(serp_calls)" -ge 1 ]; }
  poll 40 serp_called || true
  sql "UPDATE tt.integration_state SET last_error = NULL WHERE integration_id = 'websearch'" >/dev/null
  drop_recorded() { [ -n "$(state_error)" ]; }
  poll 40 drop_recorded || true
  f_n=$(serp_calls)
}
scn_drop() {
  fresh_worker || return 1
  drop_pass
  drop_err=$(state_error)
  drop_keyed=$(sql "SELECT count(*) FROM tt.integration_state s WHERE row_to_json(s)::text LIKE '%SPKEY-%'")
  req POST integrations/websearch/test '{}'
  mode drop
  apply_config
  sleep 6
  req GET integrations
  drop_api=$(grep -cF -- "$serp_key" "$scratch/resp.json")
  drop_log=$(docker logs "$(cid worker)" 2>&1 | grep -cF -- "$serp_key")
  drop_weblog=$(docker logs "$(cid web)" 2>&1 | grep -cF -- "$serp_key")
  mode normal
}
scn_drop
chk_drop() { last="requests $f_n; error: $drop_err; state rows with the key $drop_keyed; API answer $drop_api, worker log $drop_log, web log $drop_weblog"; [ "$f_n" -ge 1 ] && [ -n "$drop_err" ] && [ "$drop_keyed" = 0 ] && [ "$drop_api" = 0 ] && [ "$drop_log" = 0 ] && [ "$drop_weblog" = 0 ]; }
check 'a SerpAPI request that fails on the network records an error that holds no key, in the database, the API answer and the logs' chk_drop
leak_rawerr() { last="state rows with the key: $drop_keyed"; [ "$drop_keyed" -ge 1 ]; }

# ── Hostile, garbage and oversized answers ────────────────────────────────
scn_bad() { # MODE PROVIDER
  begin
  mode "$1"
  E_WEB=true PROVIDER=$2
  apply_config
  sleep 7
  b_rows=$(web_rows)
  b_err=$(state_error)
  b_quoted=$(sql "SELECT count(*) FROM tt.integration_state WHERE last_error LIKE '%SERVER-SAID-THIS%'")
  mode normal
}
for prov in brave tavily exa serpapi; do
  scn_bad garbage "$prov"
  chk_g() { last="rows $b_rows; error: $b_err; quoting the server $b_quoted"; [ "$b_rows" = 0 ] && [ "$b_quoted" = 0 ] && [ "$b_err" = 'parse: the answer could not be read' ]; }
  check "$prov: an answer that is not JSON stores nothing and records a fixed category" chk_g
  scn_bad huge "$prov"
  chk_h() { last="rows $b_rows; error: $b_err"; [ "$b_rows" = 0 ] && [ "$b_err" = 'request: the web search request failed' ]; }
  check "$prov: an answer over 1 MiB stores nothing and records a failure" chk_h
done
# Everything is read while the fixture still answers hostile: after a switch back
# the next pass stores the normal results beside the hostile ones.
scn_hostile() { # PROVIDER
  begin
  mode hostile
  E_WEB=true PROVIDER=${1:-brave}
  apply_config
  h_done=0
  poll 40 cve_answered "${1:-brave}" 1 && h_done=1
  b_rows=$(web_rows)
  h_badurl=$(sql "SELECT count(*) FROM tt.discussions WHERE url !~ '^https?://' OR url LIKE '%@%'")
  h_urls=$(sql "SELECT string_agg(split_part(url, '/', 3), ' ' ORDER BY url) FROM tt.discussions WHERE platform = 'web'")
  h_len=$(sql "SELECT coalesce(max(length(title)), 0) || ' ' || coalesce(max(length(snippet)), 0) FROM tt.discussions")
  h_ctl=$(sql "SELECT count(*) FROM tt.discussions WHERE title ~ '[[:cntrl:]]' OR snippet ~ '[[:cntrl:]]' OR snippet LIKE '%<script%'")
  mode normal
}
for prov in brave tavily exa serpapi; do
  scn_hostile "$prov"
  chk_hs() { last="answer stored in time: $h_done; rows $b_rows ($h_urls); bad URLs $h_badurl; longest title and snippet $h_len; control characters or tags $h_ctl"; [ "$h_done" = 1 ] && [ "$h_urls" = 'good.example.test long.example.test markup.example.test' ] && [ "$h_badurl" = 0 ] && [ "$h_len" = '300 500' ] && [ "$h_ctl" = 0 ]; }
  check "$prov: javascript:, ftp:, data: and credential links are not stored; titles are cut to 300 and snippets to 500 characters; tags and control characters are removed" chk_hs
done
leak_url() { last="non-http(s) or credential URLs stored: $h_badurl"; [ "$h_badurl" -ge 1 ]; }
# The browser looks while the fixture still answers with the hostile results.
begin
mode hostile
E_WEB=true
apply_config
hostile_stored() { [ "$(web_rows)" -ge 3 ]; }
poll 30 hostile_stored || true
TT_WEB_ITEM=$(item_id a)
export TT_WEB_ITEM
browser hostile
mode normal

# ── No key anywhere it should not be ──────────────────────────────────────
chk_no_secrets() {
  local v c n=0 dump
  snap_logs
  dump=$(sql "SELECT row_to_json(d)::text FROM tt.discussions d UNION ALL SELECT row_to_json(s)::text FROM tt.integration_state s UNION ALL SELECT row_to_json(a)::text FROM tt.audit_log a")
  req GET integrations
  cp "$scratch/resp.json" "$scratch/api-integrations.json"
  req GET "items/$(item_id a)"
  cp "$scratch/resp.json" "$scratch/api-item.json"
  for v in "$brave_key" "$tavily_key" "$exa_key" "$serp_key"; do
    [ "$(printf '%s' "$dump" | grep -cF -- "$v")" = 0 ] || n=$((n + 1))
    for c in "$scratch/worker.all" "$scratch/web.all" "$scratch/egress-proxy.all" "$TT_CONFIG" "$scratch/api-integrations.json" "$scratch/api-item.json" "$scratch/websearch.log"; do
      [ "$(grep -cF -- "$v" "$c")" = 0 ] || n=$((n + 1))
    done
  done
  last="places that hold a key: $n"
  [ "$n" = 0 ]
}
check 'none of the four keys is in the worker, web or proxy log, the config file, integration_state, discussions, the audit log or an API answer' chk_no_secrets
if validate_config; then pass 'the config file the suite wrote still validates (e2e build)'; else fail 'the config file the suite wrote still validates (e2e build)'; redact <"$scratch/validate.log" | head -n 10; fi

if [ -n "${WEBSEARCH_E2E_SKIP_NEG:-}" ]; then echo "negative proofs skipped (WEBSEARCH_E2E_SKIP_NEG is set; a full run never sets it)"; [ "$failed" -eq 0 ]; exit; fi

# ── Negative proofs: the same checks against deliberately broken builds ───
echo "negative: building the deliberately broken image"
if docker build -q --build-arg GO_TAGS="e2e brokensrc" -t "$project-broken:local" "$repo_root" >"$scratch/nb.log" 2>&1; then pass 'build the deliberately broken image'; else fail 'build the deliberately broken image'; redact <"$scratch/nb.log" | tail -n 20; exit 1; fi
scn_off_broken() {
  begin
  sleep 9
  off_calls=$(fx_count)
}
# The broken worker is already running: no fresh_worker here.
# Read while the fixture still drops: the next successful pass clears last_error.
scn_drop_broken() {
  drop_pass
  drop_keyed=$(sql "SELECT count(*) FROM tt.integration_state s WHERE row_to_json(s)::text LIKE '%SPKEY-%'")
  mode normal
}
expect_leak int-disabled 'with the toggle ignored a switched-off web search still searches' scn_off_broken leak_disabled
expect_leak int-nocap 'with the cap check removed a cap of 6 lets more than 6 requests go out' scn_cap leak_cap
expect_leak web-redirect 'with redirect following on the redirect target is reached' scn_redirect_broken leak_redirect
expect_leak web-rawerr 'with error scrubbing removed the SerpAPI key is in the stored error' scn_drop_broken leak_rawerr
expect_leak disc-nourl 'with the URL scheme check removed a javascript: link is stored' scn_hostile leak_url
printf 'negative proofs executed: %s (expected %s)\n' "$neg_ran" "$neg_expected"
if [ "$neg_ran" -eq "$neg_expected" ]; then pass "every negative proof ran ($neg_ran of $neg_expected)"; else fail "negative proofs executed: $neg_ran, expected $neg_expected"; fi
swap_normal || fail 'restart the real build'

[ "$failed" -eq 0 ]
