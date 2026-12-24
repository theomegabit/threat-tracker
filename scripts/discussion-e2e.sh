#!/usr/bin/env bash
# End-to-end proof for the discussion integrations (design §10, §8.2, §8.4;
# card #28): Hacker News, Bluesky, Mastodon, Reddit and X look up the newest
# items by CVE ID, store what they find in tt.discussions, and the item page and
# the "most discussed" and "social" widgets show it. The five platforms are
# fake hosts of one fixture (wildcard DNS on a public-range address, plain http,
# reached only through the egress proxy), so the suite needs no internet and no
# key: the keys are made up for the run.
#
# Proven: each platform stores posts for a fixture CVE (normalised, deduplicated
# across passes) and they show in item detail, "most discussed" and "social";
# a disabled or incomplete integration makes zero requests; the daily cap stops
# requests (a Reddit token request and a Bluesky session request count); the
# Reddit token is requested once and reused, a 401 drops it and the next pass
# gets a new one; a POST redirect is refused (nothing reaches the redirect
# target); a credential reaches only its own host (the fixture records whether
# an Authorization header was present, never its value); no credential value is
# in the worker or web log, integration_state, discussions or the audit log;
# hostile answers (not JSON, oversized, javascript: URLs, huge fields, markup)
# store nothing bad; Retry-After pauses a platform; the Test button makes one
# real search; zero CSP violations in the browser.
#
# Isolation, time compression, redaction and cleanup follow integrations-e2e.sh
# (one unique Compose project and port per run, an interval runs 60 times
# faster, a day stays a UTC day, nothing but this run's resources is touched,
# no container log is shown except through redact).
#
# Negative proofs: one image is built with the e2e and brokensrc tags; five
# faults are switched on one at a time (TT_E2E_BREAK) and the matching check must
# show the forbidden behaviour each time. A full run counts them (neg_expected).
#
# Needs bash, Docker with Compose, Go, Node/npm, Python 3, curl, openssl.
# TT_UI_BROWSER_DOCKER=1 uses a disposable pinned Chromium container instead of
# a native one. DISCUSSION_E2E_SKIP_NEG skips the negative proofs (for quick
# local runs; a full run never sets it).
set -uo pipefail
repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-discussion-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-discussion-e2e.XXXXXX") || exit 1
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

cat >"$scratch/compose.discussion.yaml" <<YAML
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
    command: ["discussion-fixture", "$pub_ip"]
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
export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="$repo_root/compose.yaml:$scratch/compose.discussion.yaml"
compose=(docker compose -p "$project" --project-directory "$repo_root" -f "$repo_root/compose.yaml" -f "$scratch/compose.discussion.yaml")
printf 'server:\n  bind_addr: 127.0.0.1\n  hostname: localhost\n  port: %s\n' "$TT_PORT" >"$TT_CONFIG"
if (umask 077 && env TT_SECRETS_PROVIDER=file "$repo_root/scripts/init.sh" >"$scratch/init.log" 2>&1); then pass 'generate isolated startup secrets'; else fail 'generate isolated startup secrets'; redact <"$scratch/init.log" | tail -n 20; exit 1; fi
chmod -R a+rwX "$scratch/config"
# The keys the starting config references (test values made for this run); the
# worker loads them at unlock. X and Mastodon tokens carry the prefix the fixture
# checks, so a token sent to the wrong host is refused there. No value is ever
# printed: the suite only searches the logs and the database for them.
x_token="XT-$(openssl rand -hex 16)"
masto_token="MT-$(openssl rand -hex 16)"
reddit_id="rid$(openssl rand -hex 8)"
reddit_secret="rsec$(openssl rand -hex 16)"
bsky_pw="bpw$(openssl rand -hex 12)"
printf '%s' "$x_token" >"$scratch/secrets/disc_x_token"
printf '%s' "$masto_token" >"$scratch/secrets/disc_masto_token"
printf '%s' "$reddit_id" >"$scratch/secrets/disc_reddit_id"
printf '%s' "$reddit_secret" >"$scratch/secrets/disc_reddit_secret"
printf '%s' "$bsky_pw" >"$scratch/secrets/disc_bsky_pw"
chmod 0600 "$scratch"/secrets/disc_*
cp "$TT_CONFIG" "$scratch/init.yaml"
if grep -Eq '^(sources|integrations):' "$scratch/init.yaml"; then fail 'the base config must not set sources or integrations (the suite appends them)'; exit 1; fi

# The settings apply_config writes. Each platform has a toggle; Bluesky signs in
# only when BSKY_SIGNED=1; REDDIT_FULL=0 leaves out the client secret (an
# incomplete integration); SOCIAL is the social query of X, Bluesky and Mastodon. It is padded with
# whitespace on purpose: the worker stores the cleaned query, and the social widget must match it the same way.
E_HN=false E_BSKY=false E_MASTO=false E_REDDIT=false E_X=false BSKY_SIGNED=0 REDDIT_FULL=1 CAP=200 INTERVAL=1m LOOKBACK=7d SOCIAL='"  #threatintel  "' SUBS='[netsec]'
# apply_config: the base config plus the current settings, swapped in atomically
# as an editor would.
apply_config() {
  {
    cat "$scratch/init.yaml"
    printf 'integrations:\n'
    local common
    common=$(printf 'interval: %s\n    daily_cap: %s\n    lookback: %s' "$INTERVAL" "$CAP" "$LOOKBACK")
    printf '  hackernews:\n    enabled: %s\n    %s\n' "$E_HN" "$common"
    printf '  bluesky:\n    enabled: %s\n    %s\n    social_queries: [%s]\n' "$E_BSKY" "$common" "$SOCIAL"
    if [ "$BSKY_SIGNED" = 1 ]; then printf '    handle: fx.bsky.social\n    app_password: file:///run/secrets/disc_bsky_pw\n'; fi
    printf '  mastodon:\n    enabled: %s\n    instance_url: "http://mastodon.test"\n    access_token: file:///run/secrets/disc_masto_token\n    %s\n    social_queries: [%s]\n' "$E_MASTO" "$common" "$SOCIAL"
    printf '  reddit:\n    enabled: %s\n    client_id: file:///run/secrets/disc_reddit_id\n' "$E_REDDIT"
    if [ "$REDDIT_FULL" = 1 ]; then printf '    client_secret: file:///run/secrets/disc_reddit_secret\n'; fi
    printf '    user_agent: "threattracker-e2e/1.0"\n    subreddits: %s\n    %s\n' "$SUBS" "$common"
    printf '  x:\n    enabled: %s\n    bearer_token: file:///run/secrets/disc_x_token\n    %s\n    social_queries: [%s]\n' "$E_X" "$common" "$SOCIAL"
  } >"$scratch/config/.new" && chmod 0644 "$scratch/config/.new" && mv "$scratch/config/.new" "$TT_CONFIG"
}
# The first config names every secret file (the integrations are off), so unlock
# delivers all five keys: Bluesky signed in, for its app password.
BSKY_SIGNED=1
apply_config
validate_config() { (cd "$repo_root" && go run -tags e2e ./cmd/threattracker config validate >/dev/null 2>"$scratch/validate.log"); }
if validate_config; then pass 'the starting config is valid (e2e build)'; else fail 'the starting config is valid (e2e build)'; redact <"$scratch/validate.log" | head -n 10; exit 1; fi
BSKY_SIGNED=0

stack_up=1
echo "build: image, postgres and proxy (several minutes the first time)"
if "${compose[@]}" build >"$scratch/build.log" 2>&1; then pass 'build the e2e-tagged image and the proxy'; else fail 'build the e2e-tagged image and the proxy'; redact <"$scratch/build.log" | tail -n 40; exit 1; fi
if "$repo_root/scripts/unlock.sh" >"$scratch/unlock.log" 2>&1; then pass 'start and unlock the stack'; else fail 'start and unlock the stack'; redact <"$scratch/unlock.log" | tail -n 40; "${compose[@]}" logs --no-color --tail=40 2>&1 | redact; exit 1; fi
if "${compose[@]}" up -d --no-deps fixture >"$scratch/fixture.log" 2>&1; then pass 'start the fixture (the five platforms and DNS on a public-range address)'; else fail 'start the fixture'; redact <"$scratch/fixture.log"; exit 1; fi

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

defaults() {
  E_HN=false E_BSKY=false E_MASTO=false E_REDDIT=false E_X=false BSKY_SIGNED=0 REDDIT_FULL=1 CAP=200 INTERVAL=1m LOOKBACK=7d SOCIAL='"  #threatintel  "' SUBS='[netsec]'
}
all_on() { E_HN=true E_BSKY=true E_MASTO=true E_REDDIT=true E_X=true; }
state_calls() { sql "SELECT coalesce((SELECT calls_today FROM tt.integration_state WHERE integration_id = '$1'), 0)"; }
state_error() { sql "SELECT coalesce((SELECT last_error FROM tt.integration_state WHERE integration_id = '$1'), '')"; }
drows() { sql "SELECT count(*) FROM tt.discussions WHERE platform = '$1' AND group_key = '$2'"; }
mode() { fx_ctl "mode?v=$1"; }
# begin: a clean state with every integration off and the items seeded; a
# scenario then sets its flags and applies the config, so nothing runs before it.
begin() { defaults; reset_state; seed >/dev/null; }
begin_empty() { defaults; reset_state; }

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
# so every restart first writes a config that names all five (integrations off).
stage_refs() { defaults; BSKY_SIGNED=1; apply_config; defaults; }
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

# ── Scenario: switched off, or incomplete, makes zero requests ────────────
avoid_midnight
defaults
reset_state
if seed; then pass 'seed 11 items: one with a KEV CVE the fixture knows, one with another CVE, nine plain'; else fail 'seed the items'; redact <"$scratch/seed.log" | tail -n 8; exit 1; fi
scn_off() {
  sleep 9
  off_calls=$(fx_count)
  off_rows=$(sql "SELECT count(*) FROM tt.integration_state")
}
scn_off
chk_off() { last="requests to the fixture: $off_calls; state rows: $off_rows"; [ "$off_calls" = 0 ] && [ "$off_rows" = 0 ]; }
check 'all five disabled: with candidates waiting and many intervals passed, the fixture gets zero requests and no state row is written' chk_off
leak_disabled() { last="requests while every integration is switched off: $off_calls"; [ "$off_calls" -ge 1 ]; }

# Reddit switched on without its client secret: the file is invalid, so web and
# the worker keep the last valid (disabled) configuration.
scn_incomplete() {
  E_REDDIT=true REDDIT_FULL=0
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
chk_incomplete() { last="requests: $inc_calls; GET /api/integrations while the file is invalid: $inc_code"; [ "$inc_calls" = 0 ] && [ "$inc_code" = 409 ]; }
check 'Reddit enabled without its client secret (a hand edit the validator refuses): zero requests, and the page API says the file is invalid' chk_incomplete

# ── Scenario: the Test button makes one real search ───────────────────────
# No items and no social queries: a pass has nothing to look up, so every
# request the fixture sees is a test's.
scn_test() {
  begin_empty
  all_on
  SOCIAL=''
  apply_config
  settle
  fx_reset
  local id
  test_codes=
  for id in hackernews bluesky mastodon reddit x; do
    req POST "integrations/$id/test" '{}'
    test_codes="$test_codes $id:$code"
  done
  tests_done() { [ "$(sql "SELECT count(*) FROM tt.integration_state WHERE last_test_result IS NOT NULL")" -ge 5 ]; }
  poll 45 tests_done || true
  sleep 3
  test_results=$(sql "SELECT string_agg(integration_id || '=' || coalesce(last_test_result, ''), ' ' ORDER BY integration_id) FROM tt.integration_state")
  test_hn=$(fx_hosts hn.test); test_x=$(fx_hosts x.test); test_ma=$(fx_hosts mastodon.test)
  test_bs=$(fx_hosts bskypublic.test); test_rt=$(fx_hosts reddittoken.test POST); test_ra=$(fx_hosts redditapi.test)
  test_cap=$(sql "SELECT string_agg(integration_id || '=' || calls_today, ' ' ORDER BY integration_id) FROM tt.integration_state")
}
scn_test
chk_test_ok() { last="queued:$test_codes; results: $test_results"; [ "$test_results" = 'bluesky=ok hackernews=ok mastodon=ok reddit=ok x=ok' ]; }
check 'Test: each platform answers ok after one real search through the egress proxy (X, Mastodon, Reddit with their keys)' chk_test_ok
chk_test_counts() { last="hn $test_hn, x $test_x, mastodon $test_ma, bluesky(public) $test_bs, reddit token POSTs $test_rt, reddit searches $test_ra"; [ "$test_hn" = 1 ] && [ "$test_x" = 1 ] && [ "$test_ma" = 1 ] && [ "$test_bs" = 1 ] && [ "$test_rt" = 1 ] && [ "$test_ra" = 1 ]; }
check 'Test: exactly one search per platform (Reddit also one token request), and nothing else, with no items to look up' chk_test_counts
chk_test_cap() { last="calls counted: $test_cap"; [ "$test_cap" = 'bluesky=1 hackernews=1 mastodon=1 reddit=2 x=1' ]; }
check 'Test: every request is counted against the daily cap (Reddit: the search and its token request)' chk_test_cap

# ── Scenario: the cap stops requests; the token is requested once ─────────
# Hacker News, Reddit and a signed-in Bluesky each with a cap of 6 and many
# candidates. Reddit: the token request is one of the six; Bluesky: the session
# request is one of the six (and one of them is the social query).
scn_cap() {
  begin
  E_HN=true E_REDDIT=true E_BSKY=true BSKY_SIGNED=1 CAP=6
  apply_config
  sleep 12
  cap_hn=$(fx_host hn.test)
  cap_rt=$(fx_hosts reddittoken.test POST); cap_ra=$(fx_hosts redditapi.test)
  cap_bs=$(fx_host bskyauth.test); cap_bp=$(fx_host bskypublic.test)
  cap_state="hn=$(state_calls hackernews) reddit=$(state_calls reddit) bluesky=$(state_calls bluesky)"
  cap_first=$(fx_log | awk '$2 == "hn.test"' | cut -d' ' -f6 | head -n 2 | tr '\n' ' ')
}
fresh_worker || fail 'restart the worker for a clean token cache'
scn_cap
chk_cap() { last="hn $cap_hn; reddit token $cap_rt + searches $cap_ra; bluesky(signed) $cap_bs; counted: $cap_state"; [ "$cap_hn" = 6 ] && [ "$((cap_rt + cap_ra))" = 6 ] && [ "$cap_bs" = 6 ] && [ "$cap_state" = 'hn=6 reddit=6 bluesky=6' ]; }
check 'cap: with a daily cap of 6 and many candidates, exactly 6 requests go out per platform in 12 s of intervals and 6 are counted (the Reddit token and the Bluesky session requests among them)' chk_cap
chk_cap_order() { last="first two Hacker News queries: $cap_first"; [ "$cap_first" = 'CVE-2031-3001 CVE-2031-3009 ' ]; }
check 'order: the KEV item is looked up first, then the next CVSS' chk_cap_order
chk_token_once() { last="token requests $cap_rt, searches with it $cap_ra"; [ "$cap_rt" = 1 ] && [ "$cap_ra" = 5 ]; }
check 'the Reddit token is requested once and reused for the five searches that followed' chk_token_once
chk_signed_host() { last="bluesky public host requests while signed in: $cap_bp"; [ "$cap_bp" = 0 ]; }
check 'a signed-in Bluesky searches only on its session host, never the public one' chk_signed_host
leak_cap() { last="Hacker News requests with a cap of 6: $cap_hn"; [ "$cap_hn" -gt 6 ]; }

# ── Scenario: every platform stores what it finds ─────────────────────────
scn_store() {
  begin
  all_on
  BSKY_SIGNED=1 CAP=5000
  apply_config
  stored_all() { [ "$(sql "SELECT count(*) FROM tt.discussions")" -ge 18 ]; }
  poll 60 stored_all || true
  sleep 6 # more passes: the same posts again must not add rows
  rows_hn=$(drows hackernews CVE-2031-3001); rows_bs=$(drows bluesky CVE-2031-3001); rows_ma=$(drows mastodon CVE-2031-3001)
  rows_rd=$(drows reddit CVE-2031-3001); rows_x=$(drows x CVE-2031-3001)
  rows_total=$(sql "SELECT count(*) FROM tt.discussions")
  rows_dups=$(sql "SELECT count(*) - count(DISTINCT (group_key, platform, url)) FROM tt.discussions")
  soc=$(sql "SELECT string_agg(platform || '=' || n, ' ' ORDER BY platform) FROM (SELECT platform, count(*) n FROM tt.discussions WHERE group_key = 'social:#threatintel' GROUP BY 1) t")
  other=$(sql "SELECT count(*) FROM tt.discussions WHERE group_key NOT IN ('CVE-2031-3001', 'social:#threatintel')")
}
scn_store
chk_store() { last="hn $rows_hn bluesky $rows_bs mastodon $rows_ma reddit $rows_rd x $rows_x (want 2 2 2 4 2); total $rows_total; duplicates $rows_dups"; [ "$rows_hn" = 2 ] && [ "$rows_bs" = 2 ] && [ "$rows_ma" = 2 ] && [ "$rows_rd" = 4 ] && [ "$rows_x" = 2 ] && [ "$rows_dups" = 0 ]; }
check 'each platform stores the posts it found for the fixture CVE (Reddit: its site search and its configured subreddit), and many passes later there are no duplicate rows' chk_store
chk_store_total() { last="total rows $rows_total; social: $soc; rows under other keys: $other"; [ "$rows_total" = 18 ] && [ "$other" = 0 ]; }
check 'nothing is stored for items the platforms know nothing about; the 6 social-query posts are under social:<query>' chk_store_total
chk_social() { last="social rows: $soc"; [ "$soc" = 'bluesky=2 mastodon=2 x=2' ]; }
check 'social queries run on X, Bluesky and Mastodon only (two posts each), not on Hacker News or Reddit' chk_social
chk_fields() {
  local bad
  bad=$(sql "SELECT count(*) FROM tt.discussions WHERE url !~ '^https?://' OR title IS NULL OR title = '' OR author IS NULL OR score IS NULL OR posted_at IS NULL OR fetched_at IS NULL OR length(title) > 300")
  last="rows with a missing field or a bad URL: $bad; sample: $(sql "SELECT platform || ' ' || url || ' | ' || title || ' | ' || author || ' | ' || score FROM tt.discussions WHERE platform IN ('hackernews','x') AND group_key = 'CVE-2031-3001' ORDER BY platform, url LIMIT 2" | tr '\n' ';')"
  [ "$bad" = 0 ]
}
check 'stored posts are normalised: an http(s) URL, a title, an author, a score and a posted time' chk_fields
chk_html() {
  last="titles: $(sql "SELECT title FROM tt.discussions WHERE platform = 'mastodon' AND group_key = 'CVE-2031-3001' ORDER BY url LIMIT 1")"
  [ "$(sql "SELECT count(*) FROM tt.discussions WHERE title ~ '[<>]'")" = 0 ] && [ "$(sql "SELECT count(*) FROM tt.discussions WHERE platform = 'mastodon' AND title = 'Mastodon fixture CVE-2031-3001 #1'")" = 1 ]
}
check 'Mastodon HTML content is stored as plain text' chk_html

# ── Read side: item detail ────────────────────────────────────────────────
item_a=$(item_id a)
item_c=$(item_id c)
chk_item_a() {
  req GET "items/$item_a"
  last="status $code"
  [ "$code" = 200 ] || return 1
  python3 -c 'import json,sys,re
d = json.load(open(sys.argv[1]))["discussions"]
got = {p["platform"]: p["count"] for p in d}
want = {"x": 2, "bluesky": 2, "mastodon": 2, "reddit": 4, "hackernews": 2}
assert got == want, got
for p in d:
    assert p["enabled"] is True and p["last_checked"], p["platform"]
    assert len(p["posts"]) == p["count"]
    for post in p["posts"]:
        assert re.match(r"^https?://", post["url"]), post["url"]
' "$scratch/resp.json" 2>"$scratch/py.err" || { last="$last; $(head -c 300 "$scratch/py.err")"; return 1; }
}
check 'item detail: the item with the fixture CVE lists its five platforms with their counts (2, 2, 2, 4, 2), when each was last checked, and http(s) links only' chk_item_a
chk_item_c() {
  req GET "items/$item_c"
  python3 -c 'import json,sys
d = json.load(open(sys.argv[1]))["discussions"]
assert sorted(p["platform"] for p in d) == ["bluesky", "hackernews", "mastodon", "reddit", "x"]
assert all(p["count"] == 0 and p["posts"] == [] and p["enabled"] for p in d), d
' "$scratch/resp.json" 2>"$scratch/py.err" || { last=$(head -c 300 "$scratch/py.err"); return 1; }
}
check 'item detail: an item the platforms know nothing about shows each enabled platform with a count of 0' chk_item_c

# ── Read side: widgets ────────────────────────────────────────────────────
wget_() { code=$(curl -sk --noproxy '*' --max-time 20 -o "$scratch/resp.json" -w '%{http_code}' -H "Cookie: $(jar)" -H 'X-TT-Passive: 1' "$TT_UI_URL/api/widgets/$1"); }
chk_wd() {
  wget_ 'most-discussed?window=7d'
  last="status $code"
  [ "$code" = 200 ] || return 1
  python3 -c 'import json,sys
d = json.load(open(sys.argv[1]))["items"]
assert len(d) == 1 and d[0]["id"] == int(sys.argv[2]) and d[0]["discussions"] == 12 and d[0]["platforms"] == 5, d
' "$scratch/resp.json" "$item_a" 2>"$scratch/py.err" || { last="$last; $(head -c 300 "$scratch/py.err")"; return 1; }
  wget_ 'top-list?rank_by=discussed&window=7d'
  [ "$code" = 200 ] || return 1
  python3 -c 'import json,sys
d = json.load(open(sys.argv[1]))
assert d["rank_by"] == "discussed" and [i["id"] for i in d["items"]] == [int(sys.argv[2])] and d["items"][0]["discussions"] == 12
' "$scratch/resp.json" "$item_a" 2>"$scratch/py.err" || { last="top-list: $code $(head -c 300 "$scratch/py.err")"; return 1; }
}
check 'most-discussed and the top list ranked by discussion: the one item with posts, 12 posts on 5 platforms (the social posts are not counted)' chk_wd
chk_hidden() {
  req PUT "items/$item_a/marks" '{"hidden":true}'; h1=$code
  wget_ 'most-discussed?window=7d'
  n=$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["items"]))' "$scratch/resp.json")
  req PUT "items/$item_a/marks" '{"hidden":false}'
  last="hide: $h1; items listed while hidden: $n"
  [ "$h1" = 200 ] && [ "$n" = 0 ]
}
check "most-discussed leaves out the user's hidden items" chk_hidden
chk_social_w() {
  wget_ 'social?window=7d'
  last="status $code"
  [ "$code" = 200 ] || return 1
  python3 -c 'import json,sys,re
d = json.load(open(sys.argv[1]))["posts"]
assert len(d) == 6, len(d)
assert sorted(p["platform"] for p in d) == ["bluesky"] * 2 + ["mastodon"] * 2 + ["x"] * 2
assert all(p["query"] == "#threatintel" and re.match(r"^https?://", p["url"]) for p in d)
' "$scratch/resp.json" 2>"$scratch/py.err" || { last="$last; $(head -c 300 "$scratch/py.err")"; return 1; }
}
check 'social widget: the six social-query posts, each with its query, platform and an http(s) link' chk_social_w
chk_social_limit() {
  wget_ 'social?window=7d&limit=3'; a=$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["posts"]))' "$scratch/resp.json")
  wget_ 'social?window=1h&limit=3'; b=$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["posts"]))' "$scratch/resp.json")
  wget_ 'social?limit=51'; c=$code
  last="limit 3: $a; posted before the 1 h window: $b; limit 51: $c"
  [ "$a" = 3 ] && [ "$b" = 0 ] && [ "$c" = 400 ]
}
check 'social widget: the limit and the time window are honoured and out-of-bounds values are refused' chk_social_limit
chk_widget_auth() {
  req_anon GET widgets/social; a=$code; req_anon GET widgets/most-discussed; b=$code
  last="signed out: $a $b"
  [ "$a" = 401 ] && [ "$b" = 401 ]
}
check 'both widget endpoints refuse a signed-out request' chk_widget_auth

# ── Credentials go only to their own host ─────────────────────────────────
chk_hosts() {
  local h bad=""
  for h in hn.test bskypublic.test leak.test; do
    [ "$(fx_authed "$h")" = 0 ] || bad="$bad $h"
  done
  for h in x.test mastodon.test redditapi.test reddittoken.test bskyauth.test; do
    case "$h" in reddittoken.test) ;; *) [ "$(fx_hosts "$h" GET)" -gt 0 ] || bad="$bad no-searches-on-$h" ;; esac
    # The Bluesky session POST carries the app password in its body (no header); every other request to a keyed host has one.
    [ "$(fx_log | awk -v h="$h" '$2 == h && !($3 == "POST" && h == "bskyauth.test") && $4 == 0' | wc -l | tr -d ' ')" = 0 ] || bad="$bad unauthenticated-$h"
  done
  last="problems:${bad:- none}; requests: $(for h in hn.test bskypublic.test bskyauth.test x.test mastodon.test redditapi.test reddittoken.test leak.test; do printf '%s=%s ' "$h" "$(fx_host "$h")"; done)"
  [ -z "$bad" ] && [ "$(fx_host leak.test)" = 0 ]
}
check 'credentials only go to their own host: the key-less hosts (Hacker News, public Bluesky) never see an Authorization header, every request to a keyed host carries one, and the fixture refused none (a swapped X or Mastodon token would have been a 401)' chk_hosts
chk_no_401() { last="401s in the log: $(fx_log | awk '$5 == 401' | wc -l | tr -d ' ')"; [ "$(fx_log | awk '$5 == 401' | wc -l | tr -d ' ')" = 0 ]; }
check 'no request was refused with a 401 during a normal run (each token is accepted by its own platform only)' chk_no_401

# ── A 401 drops the Reddit token and the Bluesky session ──────────────────
scn_401() {
  fx_reset
  issued_before=$(fx_issued)
  fx_ctl revoke
  sleep 8
  issued_after=$(fx_issued)
  r401=$(fx_log | awk '$2 == "redditapi.test" && $5 == 401' | wc -l | tr -d ' ')
  b401=$(fx_log | awk '$2 == "bskyauth.test" && $5 == 401' | wc -l | tr -d ' ')
  ra_ok=$(fx_log | awk '$2 == "redditapi.test" && $5 == 200' | wc -l | tr -d ' ')
  bs_ok=$(fx_log | awk '$2 == "bskyauth.test" && $3 == "GET" && $5 == 200' | wc -l | tr -d ' ')
}
scn_401
chk_401() { last="issued before: $issued_before; after: $issued_after; 401s reddit $r401 bluesky $b401; searches ok afterwards: reddit $ra_ok bluesky $bs_ok"; [ "$issued_before" = 'reddit 0 bluesky 0' ] && [ "$issued_after" = 'reddit 1 bluesky 1' ] && [ "$r401" = 1 ] && [ "$b401" = 1 ] && [ "$ra_ok" -ge 2 ] && [ "$bs_ok" -ge 2 ]; }
check 'a 401 drops the cached Reddit token and Bluesky session: one refused search each, then exactly one new token and one new session, and searching goes on' chk_401

# ── Browser ───────────────────────────────────────────────────────────────
export TT_DISC_ITEM="$item_a"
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
if (cd "$repo_root/web" && npx playwright test --config e2e/discussion.config.ts) >"$scratch/discussion.log" 2>&1; then browser_status=0; else browser_status=1; fi
while IFS= read -r line; do
  case "$line" in
    PASS\ *) pass "${line#PASS }" ;;
    FAIL\ *) fail "${line#FAIL }" ;;
    "     "*) printf '%s\n' "$line" | redact ;;
  esac
done <"$scratch/discussion.log"
if [ "$browser_status" -ne 0 ] && ! grep -q '^FAIL ' "$scratch/discussion.log"; then fail 'browser proof runner'; redact <"$scratch/discussion.log" | tail -n 30; fi

# ── A key-less Bluesky uses the public host ───────────────────────────────
scn_public() {
  begin
  E_BSKY=true BSKY_SIGNED=0
  apply_config
  sleep 8
  pub_n=$(fx_host bskypublic.test); pub_auth=$(fx_host bskyauth.test); pub_a=$(fx_authed bskypublic.test)
  pub_rows=$(drows bluesky CVE-2031-3001)
}
scn_public
chk_public() { last="public host requests $pub_n (with a header: $pub_a), session host $pub_auth, rows $pub_rows"; [ "$pub_n" -ge 2 ] && [ "$pub_a" = 0 ] && [ "$pub_auth" = 0 ] && [ "$pub_rows" = 2 ]; }
check 'Bluesky without a handle and app password searches the public host with no credentials, never the session host, and stores the posts' chk_public

# ── A POST is never redirected ────────────────────────────────────────────
scn_redirect() {
  fresh_worker || return 1
  begin
  E_REDDIT=true E_BSKY=true BSKY_SIGNED=1
  mode redirect
  apply_config
  sleep 9
  red_leak=$(fx_host leak.test)
  red_redirects=$(fx_log | awk '($2 == "reddittoken.test" || $2 == "bskyauth.test") && $5 == 307' | wc -l | tr -d ' ')
  red_search=$(fx_host redditapi.test); red_bsearch=$(fx_hosts bskyauth.test GET)
  red_rows=$(sql "SELECT count(*) FROM tt.discussions")
  # captured now: once the mode is back to normal a later pass may clear the recorded error
  red_err_r=$(state_error reddit); red_err_b=$(state_error bluesky)
  red_err="reddit: $red_err_r | bluesky: $red_err_b"
  mode normal
}
scn_redirect
chk_redirect() { last="requests that reached the redirect target: $red_leak; redirected token/session POSTs: $red_redirects; searches made: reddit $red_search bluesky $red_bsearch; rows $red_rows; errors: $red_err"; [ "$red_leak" = 0 ] && [ "$red_redirects" -ge 2 ] && [ "$red_search" = 0 ] && [ "$red_bsearch" = 0 ] && [ "$red_rows" = 0 ] && [ -n "$red_err_r" ] && [ -n "$red_err_b" ]; }
check 'a redirect answered to the Reddit token request or the Bluesky session request is refused: nothing reaches the redirect target, no search is made, nothing is stored and the failure is recorded' chk_redirect

# ── Hostile answers ───────────────────────────────────────────────────────
scn_hostile_setup() {
  begin
  all_on
  BSKY_SIGNED=1
}
scn_garbage() {
  scn_hostile_setup
  mode garbage
  apply_config
  sleep 8
  gar_rows=$(sql "SELECT count(*) FROM tt.discussions")
  gar_err_hn=$(state_error hackernews); gar_err_x=$(state_error x)
  gar_err="hn: $gar_err_hn | x: $gar_err_x | mastodon: $(state_error mastodon)"
  gar_words=$(sql "SELECT count(*) FROM tt.integration_state WHERE last_error LIKE '%SERVER-SAID-THIS%'")
  mode normal
}
scn_garbage
chk_garbage() { last="rows $gar_rows; errors: $gar_err; rows quoting the server: $gar_words"; [ "$gar_rows" = 0 ] && [ "$gar_words" = 0 ] && [ "$gar_err_hn" = 'parse: the answer could not be read' ] && [ "$gar_err_x" = 'parse: the answer could not be read' ]; }
check 'an answer that is not JSON stores nothing and records a fixed category, never the words the server sent' chk_garbage
scn_huge() {
  scn_hostile_setup
  mode huge
  apply_config
  sleep 8
  hug_rows=$(sql "SELECT count(*) FROM tt.discussions")
  hug_err_hn=$(state_error hackernews); hug_err_m=$(state_error mastodon)
  hug_err="hn: $hug_err_hn | mastodon: $hug_err_m"
  mode normal
}
scn_huge
chk_huge() { last="rows $hug_rows; errors: $hug_err"; [ "$hug_rows" = 0 ] && [ "$hug_err_hn" = too_large ] && [ "$hug_err_m" = too_large ]; }
check 'an answer over the size cap (2 MB against 1 MiB) stores nothing and records too_large' chk_huge
scn_hostile() {
  scn_hostile_setup
  mode hostile
  apply_config
  sleep 8
  hos_rows=$(sql "SELECT count(*) FROM tt.discussions")
  hos_badurl=$(sql "SELECT count(*) FROM tt.discussions WHERE url !~ '^https?://'")
  hos_js=$(sql "SELECT count(*) FROM tt.discussions WHERE url ILIKE '%javascript:%' OR title ILIKE '%javascript:%'")
  hos_maxlen=$(sql "SELECT coalesce(max(length(title)), 0) FROM tt.discussions")
  hos_markup=$(sql "SELECT count(*) FROM tt.discussions WHERE title ~ '[<>]' OR author ~ '[<>]'")
  hos_cntrl=$(sql "SELECT count(*) FROM tt.discussions WHERE title ~ '[[:cntrl:]]'")
  hos_ids=$(sql "SELECT count(*) FROM tt.discussions WHERE url LIKE '%id=abc%' OR url LIKE '%12abc%' OR url LIKE '%<script>%'")
  mode normal
}
scn_hostile
chk_hostile() { last="rows $hos_rows; non-http(s) URLs $hos_badurl; javascript: $hos_js; longest title $hos_maxlen; markup $hos_markup; control characters $hos_cntrl; invalid ids $hos_ids"; [ "$hos_rows" -ge 5 ] && [ "$hos_badurl" = 0 ] && [ "$hos_js" = 0 ] && [ "$hos_maxlen" = 300 ] && [ "$hos_markup" = 0 ] && [ "$hos_cntrl" = 0 ] && [ "$hos_ids" = 0 ]; }
check 'hostile fields: javascript: URLs, invalid ids and handles are dropped; markup and control characters are removed; 100 KB titles are cut to 300 characters; the valid posts are still stored' chk_hostile
leak_url() { last="javascript: rows $hos_js"; [ "$hos_js" -ge 1 ]; }
leak_limit() { last="longest title $hos_maxlen"; [ "$hos_maxlen" -gt 300 ]; }

# ── Reddit token reuse (the broken build requests a token every time) ─────
scn_reuse() {
  begin
  E_REDDIT=true
  apply_config
  sleep 10
  reuse_issued=$(fx_log | awk '$2 == "reddittoken.test" && $3 == "POST"' | wc -l | tr -d ' ')
  reuse_searches=$(fx_log | awk '$2 == "redditapi.test" && $5 == 200' | wc -l | tr -d ' ')
}
scn_reuse
chk_reuse() { last="token requests $reuse_issued for $reuse_searches searches"; [ "$reuse_searches" -ge 6 ] && [ "$reuse_issued" -le 2 ]; }
check 'across many passes Reddit asks for a token only when the cached one was refused or expired (at most twice for 6+ searches)' chk_reuse
leak_reuse() { last="token requests $reuse_issued for $reuse_searches searches"; [ "$reuse_searches" -ge 4 ] && [ "$reuse_issued" -ge 4 ]; }

# ── Retry-After: a 429 pauses the platform ────────────────────────────────
scn_rate() {
  begin
  E_HN=true
  mode rate
  apply_config
  sleep 9
  rate_n=$(fx_hosts hn.test)
  rate_err=$(state_error hackernews)
  rate_calls=$(state_calls hackernews)
  mode normal
}
scn_rate
chk_rate() { last="requests $rate_n; counted $rate_calls; last error: $rate_err"; [ "$rate_n" = 1 ] && [ "$rate_calls" = 1 ] && [[ $rate_err == 'rate_limited:'* || $rate_err == 'http_status: HTTP 429' ]]; }
check 'a 429 with Retry-After stops the platform: one request in 9 s of one-second intervals, recorded as rate-limited' chk_rate

# ── Secrets are nowhere they should not be ────────────────────────────────
chk_no_secrets() {
  local v c n=0 dump l
  snap_logs
  dump=$(sql "SELECT row_to_json(d)::text FROM tt.discussions d UNION ALL SELECT row_to_json(s)::text FROM tt.integration_state s UNION ALL SELECT row_to_json(a)::text FROM tt.audit_log a")
  for v in "$x_token" "$masto_token" "$reddit_id" "$reddit_secret" "$bsky_pw"; do
    [ "$(printf '%s' "$dump" | grep -cF -- "$v")" = 0 ] || n=$((n + 1))
    for c in worker web egress-proxy; do
      [ "$(grep -cF -- "$v" "$scratch/$c.all")" = 0 ] || n=$((n + 1))
    done
    [ "$(grep -cF -- "$v" "$TT_CONFIG")" = 0 ] || n=$((n + 1))
  done
  last="places that hold a credential value: $n"
  [ "$n" = 0 ]
}
check 'none of the five credential values is in the worker, web or proxy log, the config file, integration_state, discussions or the audit log' chk_no_secrets
chk_logs_clean() {
  n=$(grep -c 'disc_x_token\|disc_masto_token\|disc_reddit\|disc_bsky_pw' "$scratch/worker.all" "$scratch/web.all" | awk -F: '{s += $2} END {print s + 0}')
  last="log lines naming a key file: $n"
  [ "$n" = 0 ]
}
check 'neither the worker nor web logged a key file name or reference' chk_logs_clean
if validate_config; then pass 'the config file the suite wrote still validates (e2e build)'; else fail 'the config file the suite wrote still validates (e2e build)'; redact <"$scratch/validate.log" | head -n 10; fi

if [ -n "${DISCUSSION_E2E_SKIP_NEG:-}" ]; then echo "negative proofs skipped (DISCUSSION_E2E_SKIP_NEG is set; a full run never sets it)"; [ "$failed" -eq 0 ]; exit; fi

# ── Negative proofs: the same checks against deliberately broken builds ───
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
echo "negative: building the deliberately broken image"
if docker build -q --build-arg GO_TAGS="e2e brokensrc" -t "$project-broken:local" "$repo_root" >"$scratch/nb.log" 2>&1; then pass 'build the deliberately broken image'; else fail 'build the deliberately broken image'; redact <"$scratch/nb.log" | tail -n 20; exit 1; fi

scn_cap_hn() {
  begin
  E_HN=true CAP=6
  apply_config
  sleep 10
  cap_hn=$(fx_host hn.test)
}
scn_off_broken() {
  begin
  sleep 9
  off_calls=$(fx_count)
}
expect_leak disc-noreserve 'with the reservation before each request removed a cap of 6 lets more than 6 requests go out' scn_cap_hn leak_cap
expect_leak int-disabled 'with the toggle ignored a switched-off integration still searches' scn_off_broken leak_disabled
expect_leak disc-nourl 'with the URL scheme check removed a javascript: link is stored' scn_hostile leak_url
expect_leak disc-notokencache 'with the token cache bypassed Reddit asks for a token on every search' scn_reuse leak_reuse
expect_leak disc-nolimit 'with the field length cap removed a 100 KB title is stored' scn_hostile leak_limit
printf 'negative proofs executed: %s (expected %s)\n' "$neg_ran" "$neg_expected"
if [ "$neg_ran" -eq "$neg_expected" ]; then pass "every negative proof ran ($neg_ran of $neg_expected)"; else fail "negative proofs executed: $neg_ran, expected $neg_expected"; fi
swap_normal || fail 'restart the real build'

[ "$failed" -eq 0 ]
