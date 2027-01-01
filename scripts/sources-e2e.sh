#!/usr/bin/env bash
# End-to-end proof for the sources card (design §5): the scheduler, the built-in
# connectors, the ingestion pipeline and the web endpoints that manage sources.
# Brings up the real Compose stack under a unique project name and a fixture
# standing in for "the public internet" (a feed/API server and a DNS server on a
# public-range address, reached only through the egress proxy), so the suite
# needs no internet. It publishes only the web port and the fixture's control
# port, both on random free loopback ports, and it only ever touches containers,
# networks, volumes and images of its own project (cleanup also runs on abort).
#
# Time is compressed: the worker is built with the e2e tag and runs every source
# interval 240 times faster (1m becomes 250 ms), so backoff, jitter and the
# ten-failure limit play out in seconds. Real intervals are never touched.
#
# Every key check has a negative twin that must FAIL against a deliberately
# broken build (tag brokensrc; the fault is chosen at run time with
# TT_E2E_BREAK, one image, several faults). No secret value is printed: logs
# shown on a failure go through redact(). Needs bash, Docker with Compose,
# Python 3, curl, openssl and sha256sum or shasum.

set -o pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-sources-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-sources-e2e.XXXXXX") || exit 1
export BUILDX_CONFIG="$scratch/buildx"
passed=0
failed=0
neg_ran=0 # negative proofs executed (expect_leak calls); a full run must end with neg_expected
neg_expected=44 # the number of expect_leak calls in this file; update it when a proof is added or removed
stack_up=0
last=
bg_pids=()
images=("$project:local" "$project-postgres:local" "$project-smokescreen:local" "$project-broken:local")
scale=240 # source intervals run this many times faster

pass() { passed=$((passed + 1)); printf 'PASS %s\n' "$1"; }
fail() {
  failed=$((failed + 1))
  printf 'FAIL %s\n' "$1"
  if [ -n "$last" ]; then printf '     got: %s\n' "$(printf '%s' "$last" | redact | head -c 400)"; fi
}
# check LABEL CMD...: CMD may leave a note in $last, which is shown on failure.
check() {
  label=$1
  shift
  last=
  if "$@"; then
    pass "$label"
    # TT_SOURCES_E2E_VERBOSE=1 also shows what a check measured.
    if [ -n "${TT_SOURCES_E2E_VERBOSE-}" ] && [ -n "$last" ]; then printf '     measured: %s\n' "$(printf '%s' "$last" | redact | head -c 300)"; fi
  else
    fail "$label"
  fi
}
# expect_leak LABEL CMD...: a negative proof. CMD succeeds only if the broken
# build really did the forbidden thing (and left data to prove it), so a Docker
# or startup error cannot pass for it.
expect_leak() {
  label=$1
  shift
  last=
  neg_ran=$((neg_ran + 1))
  if "$@"; then pass "negative: $label"; else fail "negative: $label (the broken build did not do the forbidden thing)"; fi
}
poll() {
  local n=$1
  shift
  for _ in $(seq 1 "$n"); do "$@" && return 0; sleep 1; done
  return 1
}

# give_back_scratch: chown the scratch tree to the host user from a throwaway
# root container of this run (the postgres image has a shell and chown). It is a
# no-op when that image was never built. The container is named after the run so
# the leftover check can see it, and is removed even if the command fails.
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
  for pid in "${bg_pids[@]}"; do kill "$pid" >/dev/null 2>&1; done
  if [ "$stack_up" -eq 1 ]; then
    if "${compose[@]}" down -v --remove-orphans >"$scratch/cleanup.log" 2>&1; then pass 'cleanup isolated compose project and volumes'; else fail 'cleanup isolated compose project and volumes'; fi
  fi
  # web (uid 65532) creates .history with mode 0700 in the bind-mounted config
  # directory. On native Linux the host user can neither enter nor remove it, so
  # hand the scratch tree back to the host user from inside a one-shot container
  # (before the images go). Docker Desktop maps ownership and needs none of this.
  give_back_scratch
  # The standalone proof container (no Compose label) is removed by name, so an
  # aborted run cannot leave it behind to hold the broken image.
  docker rm -f "$project-proof" >/dev/null 2>&1 || true
  docker network rm "$project-probe" >/dev/null 2>&1 || true
  docker image rm "${images[@]}" >/dev/null 2>&1 || true
  left=$(docker ps -a -q --filter "label=com.docker.compose.project=$project" 2>/dev/null | wc -l | tr -d ' ')
  left_nets=$(docker network ls -q --filter "label=com.docker.compose.project=$project" 2>/dev/null | wc -l | tr -d ' ')
  left_vols=$(docker volume ls -q --filter "label=com.docker.compose.project=$project" 2>/dev/null | wc -l | tr -d ' ')
  left_imgs=$(docker image ls -q "$project*" 2>/dev/null | wc -l | tr -d ' ')
  left_probe=$(docker network ls -q --filter "name=^$project-probe\$" 2>/dev/null | wc -l | tr -d ' ')
  left_helper=$(docker ps -a -q --filter "name=^$project-chown\$" 2>/dev/null | wc -l | tr -d ' ')
  left_proof=$(docker ps -a -q --filter "name=^$project-proof\$" 2>/dev/null | wc -l | tr -d ' ')
  if [ "$left$left_nets$left_vols$left_imgs$left_probe$left_helper$left_proof" = 0000000 ]; then pass 'no containers, networks, volumes or images of this run remain'; else fail "leftovers: containers=$left networks=$left_nets volumes=$left_vols images=$left_imgs probe-network=$left_probe helper=$left_helper proof=$left_proof"; fi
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

for tool in docker python3 curl openssl; do
  command -v "$tool" >/dev/null 2>&1 || { fail "$tool is required"; exit 1; }
done
if command -v sha256sum >/dev/null 2>&1; then sha8() { printf '%s' "$1" | sha256sum | cut -c1-8; }; else sha8() { printf '%s' "$1" | shasum -a 256 | cut -c1-8; }; fi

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
pub_prefix=$(pick_prefix 11) || { fail 'find a free public-range test subnet'; exit 1; }
pub_ip="$pub_prefix.10"
pass "test subnet chosen (public-range $pub_prefix.0/24)"

free_port() { python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
TT_PORT=$(free_port) || exit 1
ctl_port=$(free_port) || exit 1
api_token=$(openssl rand -hex 16)
nvd_key=$(openssl rand -hex 16)
gh_token=$(openssl rand -hex 16)

cat >"$scratch/compose.sources.yaml" <<YAML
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
      # The fixtures standing in for the two official API hosts (the real ones
      # are https and out of reach). Any other host is a mirror: no integration key.
      TT_E2E_OFFICIAL_NVD: http://nvd.test
      TT_E2E_OFFICIAL_GITHUB: http://gh.test
  migrate:
    image: $project:local
    build:
      args:
        GO_TAGS: e2e
  postgres:
    image: $project-postgres:local
  egress-proxy:
    image: $project-smokescreen:local
    dns: [$pub_ip]
    networks:
      pub: {}
  fixture:
    image: $project:local
    command: ["sources-fixture", "$pub_ip"]
    environment:
      FIXTURE_TOKEN: "$api_token"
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

mkdir -p "$scratch/config" "$scratch/certs" "$scratch/secrets"
export TT_CONFIG_DIR="$scratch/config" TT_CERTS_DIR="$scratch/certs" TT_CONFIG="$scratch/config/threattracker.yaml"
export TT_SECRETS_STORE="$scratch/secrets" TT_SECRETS_STAGE="$scratch/run-secrets"
export TT_BIND_ADDR=127.0.0.1 TT_PORT
export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="$repo_root/compose.yaml:$scratch/compose.sources.yaml"
compose=(docker compose -p "$project" --project-directory "$repo_root" -f "$repo_root/compose.yaml" -f "$scratch/compose.sources.yaml")
printf 'server:\n  bind_addr: 127.0.0.1\n  port: %s\n' "$TT_PORT" >"$TT_CONFIG"
# web (uid 65532) saves the config through the UI endpoints, so the directory
# is open to it (this is a throwaway scratch directory).
chmod 0777 "$scratch/config"
chmod 0755 "$scratch/certs"

if (umask 077 && env TT_SECRETS_PROVIDER=file "$repo_root/scripts/init.sh" >"$scratch/init.log" 2>&1); then pass 'generate isolated startup secrets'; else fail 'generate isolated startup secrets'; redact <"$scratch/init.log" | tail -n 20; exit 1; fi
# init.sh ran on the host (umask 077), so the config history directory it made
# (.history, 0700) belongs to the runner. On native Linux web (uid 65532) then
# cannot archive into it and every UI save fails. Open the scratch config tree
# to web as well (throwaway scratch only; holds references, never secrets).
chmod -R a+rwX "$scratch/config"
# The secrets the sources will use travel as file:// references (the worker
# loads them at unlock). They are test values, made for this run.
# A source's secret is "<origin> <credential>" (the worker sends the credential
# only to that origin); the integration keys are bare, as they always were.
printf '%s' "http://api.test $api_token" >"$scratch/secrets/src_api_token"
printf '%s' "$nvd_key" >"$scratch/secrets/src_nvd_key"
printf '%s' "$gh_token" >"$scratch/secrets/src_gh_token"
# Credentials of one, two and three bytes, for the redaction checks. They use
# characters none of the worker's own messages contain.
short1='~' short2='~^' short3='~^|'
printf '%s' "http://api.test $short1" >"$scratch/secrets/src_short1"
printf '%s' "http://api.test $short2" >"$scratch/secrets/src_short2"
printf '%s' "http://api.test $short3" >"$scratch/secrets/src_short3"
chmod 0600 "$scratch/secrets/src_api_token" "$scratch/secrets/src_nvd_key" "$scratch/secrets/src_gh_token" "$scratch/secrets/src_short1" "$scratch/secrets/src_short2" "$scratch/secrets/src_short3"
cp "$TT_CONFIG" "$scratch/init.yaml"
if grep -Eq '^(sources|integrations):' "$scratch/init.yaml"; then fail 'the base config must not set sources or integrations (the suite appends them)'; exit 1; fi
cat "$scratch/init.yaml" - >"$scratch/base.yaml" <<YAML
integrations:
  nvd:
    enabled: true
    api_key: file:///run/secrets/src_nvd_key
  github:
    enabled: true
    token: file:///run/secrets/src_gh_token
YAML
chmod 0644 "$scratch/base.yaml"
# The first config names the three file secrets (disabled source), so unlock
# delivers them to the worker.
{
  cat "$scratch/base.yaml"
  cat <<YAML
sources:
  - id: holder
    name: holder
    type: json-api
    url: http://api.test/v1/alerts
    enabled: false
    interval: 1d
    trust: 1
    auth: {header: Authorization, value: "Bearer {{secret}}", secret: file:///run/secrets/src_api_token}
    mapping: {items: "\$.data[*]", title: "\$.headline", link: "\$.url"}
YAML
  for n in 1 2 3; do
    cat <<YAML
  - id: holder$n
    name: holder$n
    type: json-api
    url: http://api.test/v1/alerts
    enabled: false
    interval: 1d
    trust: 1
    auth: {header: Authorization, value: "Bearer {{secret}}", secret: file:///run/secrets/src_short$n}
    mapping: {items: "\$.data[*]", title: "\$.headline", link: "\$.url"}
YAML
  done
} >"$TT_CONFIG"
if (cd "$repo_root" && go run ./cmd/threattracker config validate >/dev/null 2>"$scratch/validate.log"); then pass 'the starting config is valid'; else fail 'the starting config is valid'; redact <"$scratch/validate.log" | head -n 10; exit 1; fi

stack_up=1
echo "build: image, postgres and proxy (several minutes the first time)"
if "${compose[@]}" build >"$scratch/build.log" 2>&1; then pass 'build the e2e-tagged image and the proxy'; else fail 'build the e2e-tagged image and the proxy'; redact <"$scratch/build.log" | tail -n 40; exit 1; fi
if "$repo_root/scripts/unlock.sh" >"$scratch/unlock.log" 2>&1; then pass 'start and unlock the stack'; else fail 'start and unlock the stack'; redact <"$scratch/unlock.log" | tail -n 40; "${compose[@]}" logs --no-color --tail=40 2>&1 | redact; exit 1; fi
if "${compose[@]}" up -d --no-deps fixture >"$scratch/fixture.log" 2>&1; then pass 'start the fixture (feeds, APIs and DNS on a public-range address)'; else fail 'start the fixture'; cat "$scratch/fixture.log"; exit 1; fi

cid() { "${compose[@]}" ps -aq "$1" 2>/dev/null | head -n 1; }
worker_id=$(cid worker)
proxy_id=$(cid egress-proxy)
postgres_id=$(cid postgres)
web_id=$(cid web)
health_of() { docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$1" 2>/dev/null; }
all_healthy() { for id in "$web_id" "$worker_id" "$proxy_id" "$postgres_id"; do [ "$(health_of "$id")" = healthy ] || return 1; done; }
if poll 90 all_healthy; then pass 'web, worker, egress-proxy and postgres healthy'; else fail 'web, worker, egress-proxy and postgres healthy'; "${compose[@]}" ps; "${compose[@]}" logs --no-color --tail=40 2>&1 | redact; exit 1; fi
if poll 60 bash -c 'docker logs "$0" 2>&1 | grep -q "egress policy loaded"' "$proxy_id"; then pass 'egress-proxy loaded its first policy'; else fail 'egress-proxy loaded its first policy'; exit 1; fi
ctl() { curl -s --noproxy '*' --max-time 5 "$@"; }
if poll 30 bash -c "curl -s --noproxy '*' --max-time 3 http://127.0.0.1:$ctl_port/ctl/ping | grep -q pong"; then pass 'fixture control port answers'; else fail 'fixture control port answers'; exit 1; fi
if poll 30 bash -c 'docker logs "$0" 2>&1 | grep -q "source scheduler starting"' "$worker_id"; then pass 'worker started the source scheduler'; else fail 'worker started the source scheduler'; docker logs --tail 20 "$worker_id" 2>&1 | redact; exit 1; fi

# ── Helpers ───────────────────────────────────────────────────────────────

sql() { docker exec -i --user postgres "$postgres_id" psql -X -q -A -t -w -v ON_ERROR_STOP=1 -U postgres -d threattracker -c "$1" 2>&1 | tr -d '\r'; }
# fx_mode HOST PATH [CODE [RETRY_AFTER [DELAY_MS [LOCATION [RETRY_RAW]]]]]
fx_mode() { ctl -G -X POST "http://127.0.0.1:$ctl_port/ctl/mode" --data-urlencode "host=$1" --data-urlencode "path=$2" --data-urlencode "code=${3:-0}" --data-urlencode "retry_after=${4:-0}" --data-urlencode "delay_ms=${5:-0}" --data-urlencode "loc=${6-}" --data-urlencode "retry_raw=${7-}" >/dev/null; }
fx_log() { ctl "http://127.0.0.1:$ctl_port/ctl/log?host=$1&path=$2"; }
fx_count() { fx_log "$1" "$2" | grep -c .; }
fx_maxconc() { ctl "http://127.0.0.1:$ctl_port/ctl/maxconc?host=$1" | tr -d '[:space:]'; }
# fx_barrier HOST N TIMEOUT_MS: hold every request to HOST until N are waiting at
# once (released) or TIMEOUT_MS passes (timedout). fx_barrier_wait HOST SECONDS
# polls until it has let go and prints "released N" or "timedout N" (N = requests
# that were waiting), or "none"/"waiting N" if it never did.
fx_barrier() { ctl -G -X POST "http://127.0.0.1:$ctl_port/ctl/barrier" --data-urlencode "host=$1" --data-urlencode "n=$2" --data-urlencode "timeout_ms=$3" >/dev/null; }
fx_barrier_status() { ctl "http://127.0.0.1:$ctl_port/ctl/barrier/status?host=$1" | tr -d '\r'; }
fx_barrier_wait() {
  local i st=
  for i in $(seq 1 "$(($2 * 2))"); do
    st=$(fx_barrier_status "$1")
    case $st in released*|timedout*) break ;; esac
    sleep 0.5
  done
  printf '%s' "$st"
}
fx_reset() { ctl -X POST "http://127.0.0.1:$ctl_port/ctl/reset" >/dev/null; }

# set_sources: the base config plus the sources on stdin (list items), swapped
# in atomically as an editor would. set_sources_none: no sources at all.
set_sources() { { cat "$scratch/base.yaml"; printf 'sources:\n'; cat; } >"$scratch/config/.new" && chmod 0644 "$scratch/config/.new" && mv "$scratch/config/.new" "$TT_CONFIG"; }
set_sources_none() { { cat "$scratch/base.yaml"; printf 'sources: []\n'; } >"$scratch/config/.new" && chmod 0644 "$scratch/config/.new" && mv "$scratch/config/.new" "$TT_CONFIG"; }
# src ID TYPE URL [INTERVAL [ENABLED]]: one source entry for set_sources.
src() { printf '  - id: %s\n    name: "%s"\n    type: %s\n    url: %s\n    enabled: %s\n    interval: %s\n    tags: [e2e]\n    trust: 3\n' "$1" "$1" "$2" "$3" "${5:-true}" "${4:-1m}"; }
src_json() { src_json_at "$1" http://api.test/v1/alerts src_api_token; }
# src_json_at ID URL SECRET-FILE [HEADER [VALUE]]: a json-api source with an auth
# header (Authorization: Bearer by default) and the mapping.
src_json_at() {
  local header=${4:-Authorization} value=${5-}
  [ -n "$value" ] || value='Bearer {{secret}}'
  printf '  - id: %s\n    name: "%s"\n    type: json-api\n    url: %s\n    enabled: true\n    interval: 1m\n    trust: 3\n' "$1" "$1" "$2"
  printf '    auth:\n      header: %s\n      value: "%s"\n      secret: file:///run/secrets/%s\n' "$header" "$value" "$3"
  printf '    mapping:\n      items: "$.data[*]"\n      title: "$.headline"\n      link: "$.url"\n      published: "$.published_at"\n      body: "$.description"\n'
}
# reset_state: no sources, empty runtime tables, a clean fixture log.
reset_state() {
  set_sources_none
  sleep 3
  sql 'TRUNCATE tt.items, tt.item_sources, tt.item_urls, tt.source_runs, tt.source_state, tt.poll_requests CASCADE' >/dev/null
  fx_reset
}
n_items() { sql "SELECT count(*) FROM tt.items WHERE source_id='$1'"; }
n_runs() { local extra=; [ -n "${2-}" ] && extra=" AND status='$2'"; sql "SELECT count(*) FROM tt.source_runs WHERE source_id='$1'$extra"; }
items_are() { [ "$(n_items "$1")" = "$2" ]; } # SOURCE COUNT

# ── An authenticated session for the HTTP checks ──────────────────────────
# The sign-in flows have their own suite (auth-e2e). Here a signed-in user and
# session are seeded straight into the database, so the source endpoints can be
# driven with curl.
session=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
sql "INSERT INTO tt.users (username, auth_mode) VALUES ('e2e', 'passkey-only');
INSERT INTO tt.webauthn_credentials (user_id, credential_id, public_key) SELECT id, '\\x0102030405', '\\x00' FROM tt.users WHERE username='e2e';
INSERT INTO tt.sessions (id_hash, user_id, expires_at, reauth_at) SELECT sha256(convert_to('$session', 'UTF8')), id, now() + interval '2 hours', now() FROM tt.users WHERE username='e2e'" >/dev/null
base_url="https://127.0.0.1:$TT_PORT"
csrf=$(curl -sk --noproxy '*' --max-time 10 -H "Cookie: __Host-tt_session=$session" "$base_url/api/session" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("csrf",""))')
if [ -n "$csrf" ]; then pass 'a seeded signed-in session is accepted by web'; else fail 'a seeded signed-in session is accepted by web'; exit 1; fi
api_code=
# api METHOD PATH [BODY]: a signed-in request with the CSRF header; the status
# lands in $api_code and the body in $last.
api() {
  local args=(-sk --noproxy '*' --max-time 15 -o "$scratch/api.out" -w '%{http_code}' -X "$1" -H "Cookie: __Host-tt_session=$session" -H "X-TT-CSRF: $csrf" -H 'Content-Type: application/json')
  [ -n "${3-}" ] && args+=(--data "$3")
  api_code=$(curl "${args[@]}" "$base_url$2")
  last=$(cat "$scratch/api.out")
}
# api_nocsrf METHOD PATH BODY: the same without the CSRF header.
api_nocsrf() {
  api_code=$(curl -sk --noproxy '*' --max-time 15 -o "$scratch/api.out" -w '%{http_code}' -X "$1" -H "Cookie: __Host-tt_session=$session" -H 'Content-Type: application/json' --data "${3-}" "$base_url$2")
  last=$(cat "$scratch/api.out")
}
api_anon() { api_code=$(curl -sk --noproxy '*' --max-time 15 -o "$scratch/api.out" -w '%{http_code}' -X "$1" -H 'Content-Type: application/json' ${3:+--data "$3"} "$base_url$2"); last=$(cat "$scratch/api.out"); }
cfg_hash() { if command -v sha256sum >/dev/null 2>&1; then sha256sum <"$TT_CONFIG" | cut -c1-16; else shasum -a 256 <"$TT_CONFIG" | cut -c1-16; fi; }

# ── Scenario: the pipeline (file edits, connectors, dedupe, hostile input) ─

scn_pipeline() {
  reset_state
  # fx-a before fx-b: the syndicated copies must arrive second.
  {
    src fx-rss feed http://feeds.test/rss.xml
    src fx-rss091 feed http://feeds.test/rss091.xml
    src fx-atom feed http://feeds.test/atom.xml
    src fx-jsonfeed feed http://feeds.test/feed.json
    src fx-big feed http://feeds.test/big.xml
    src fx-a feed http://a.test/synd/a.xml
    src fx-kev cisa-kev http://kev.test/kev.json
    src fx-nvd nvd-cve http://nvd.test/rest/json/cves/2.0
    src fx-ghsa github-advisories http://gh.test/advisories
    src fx-notfeed feed http://feeds.test/not-a-feed.xml
    src fx-garbage cisa-kev http://kev.test/garbage.json
    src_json fx-json
  } | set_sources
  poll 60 items_are fx-rss 4 && poll 30 items_are fx-a 2 && poll 30 items_are fx-json 3 && poll 30 items_are fx-big 200 || true
  # Now the syndicated copies, and some time for the repeat polls (304s).
  {
    src fx-rss feed http://feeds.test/rss.xml
    src fx-rss091 feed http://feeds.test/rss091.xml
    src fx-atom feed http://feeds.test/atom.xml
    src fx-jsonfeed feed http://feeds.test/feed.json
    src fx-big feed http://feeds.test/big.xml
    src fx-a feed http://a.test/synd/a.xml
    src fx-b feed http://b.test/synd/b.xml
    src fx-kev cisa-kev http://kev.test/kev.json
    src fx-nvd nvd-cve http://nvd.test/rest/json/cves/2.0
    src fx-ghsa github-advisories http://gh.test/advisories
    src fx-notfeed feed http://feeds.test/not-a-feed.xml
    src fx-garbage cisa-kev http://kev.test/garbage.json
    src_json fx-json
  } | set_sources
  poll 40 b_done || true
  poll 30 repeat_polls_done || true
  # The auth header must not leak when its request fails: make the API error.
  fx_mode api.test /v1/alerts 500
  poll 30 bash -c "[ \"\$(curl -s --noproxy '*' http://127.0.0.1:$ctl_port/ctl/log?host=api.test | grep -c .)\" -ge 3 ]" || true
  poll 30 json_error_seen || true
  fx_mode api.test /v1/alerts 0
}
b_done() { [ "$(n_runs fx-b)" -ge 1 ] 2>/dev/null; }
repeat_polls_done() { [ "$(n_runs fx-rss not_modified)" -ge 1 ] || [ "$(n_runs fx-rss)" -ge 6 ]; }
json_error_seen() { [ "$(sql "SELECT count(*) FROM tt.source_runs WHERE source_id='fx-json' AND status='error'")" -ge 1 ]; }

chk_rss() {
  last=$(sql "SELECT count(*) || ' ' || count(*) FILTER (WHERE canonical_url='https://feeds.test/post/one') FROM tt.items WHERE source_id='fx-rss'")
  [ "$last" = '4 1' ]
}
leak_canon() { [ "$(n_items fx-rss)" = 4 ] && [ "$(sql "SELECT count(*) FROM tt.items WHERE source_id='fx-rss' AND canonical_url LIKE '%utm_source=%'")" = 1 ]; }
chk_first_run_counts() {
  last=$(sql "SELECT status || ' ' || http_status || ' new=' || items_new || ' dup=' || items_dup FROM tt.source_runs WHERE source_id='fx-rss' ORDER BY id LIMIT 1")
  [ "$last" = 'ok 200 new=4 dup=0' ]
}
chk_304() {
  local n
  n=$(n_runs fx-rss not_modified)
  last="not_modified runs=$n requests with If-None-Match=$(fx_log feeds.test /rss.xml | grep -c 'inm="rss-v1"')"
  [ "$n" -ge 1 ] && grep -q 'inm="rss-v1"' <<<"$(fx_log feeds.test /rss.xml)" && items_are fx-rss 4 &&
    [ "$(sql "SELECT count(*) FILTER (WHERE status='not_modified') = count(*) FILTER (WHERE status='not_modified' AND http_status=304 AND items_new=0 AND items_dup=0) FROM tt.source_runs WHERE source_id='fx-rss'")" = t ]
}
leak_no304() { [ "$(n_runs fx-rss ok)" -ge 3 ] && [ "$(n_runs fx-rss not_modified)" = 0 ] && ! grep -q 'inm="rss-v1"' <<<"$(fx_log feeds.test /rss.xml)"; }
chk_syndication() {
  last=$(sql "SELECT (SELECT count(*) FROM tt.items WHERE source_id='fx-a') || ' ' || (SELECT count(*) FROM tt.items WHERE source_id='fx-b') || ' ' || (SELECT count(*) FROM tt.items WHERE title LIKE 'Syndicated story X%' OR canonical_url LIKE 'https://a.test/y%') || ' ' || (SELECT string_agg(matched_by, ',' ORDER BY matched_by) FROM tt.item_sources WHERE source_id='fx-b')")
  [ "$last" = '2 0 2 content,url' ]
}
chk_syndication_run() {
  last=$(sql "SELECT items_new || '/' || items_dup FROM tt.source_runs WHERE source_id='fx-b' AND status='ok' ORDER BY id LIMIT 1")
  [ "$last" = '0/2' ]
}
# Each dedupe rule is switched off on its own, so the check names the rule that
# failed: fx-b's "Story Y" copy shares fx-a's canonical URL (after stripping
# tracking parameters) but not its words; its "story X" reprint shares the words
# but not the URL.
leak_dedupe_url() { [ "$(n_items fx-a)" = 2 ] && [ "$(sql "SELECT count(*) FROM tt.items WHERE source_id='fx-b' AND canonical_url='https://a.test/y'")" -ge 1 ] && [ "$(sql "SELECT count(*) FROM tt.items WHERE source_id='fx-b' AND title='Syndicated story X'")" = 0 ]; }
leak_dedupe_content() { [ "$(n_items fx-a)" = 2 ] && [ "$(sql "SELECT count(*) FROM tt.items WHERE source_id='fx-b' AND title='Syndicated story X'")" -ge 1 ] && [ "$(sql "SELECT count(*) FROM tt.items WHERE source_id='fx-b' AND canonical_url='https://a.test/y'")" = 0 ]; }
chk_hostile() {
  local text
  text=$(sql "SELECT text_sanitized FROM tt.items WHERE source_id='fx-rss' AND title='Fixture RSS item two'")
  last=$text
  [ -n "$text" ] || return 1
  for bad in '<script' 'alert(' '<style' 'display:none' '<img' 'pixel.gif' 'javascript:' 'onclick' 'onmouseover' '<iframe' 'evil.test'; do
    case $text in *"$bad"*) last="contains $bad: $text"; return 1 ;; esac
  done
  case $text in *'href="https://feeds.test/ok"'*) ;; *) last="the good link is gone: $text"; return 1 ;; esac
  kev=$(sql "SELECT text_sanitized FROM tt.items WHERE title LIKE 'CVE-2099-0003%'")
  case $kev in *'<script'*|'') last="kev text: $kev"; return 1 ;; esac
}
leak_sanitize() { grep -q '<script' <<<"$(sql "SELECT text_sanitized FROM tt.items WHERE source_id='fx-rss' AND title='Fixture RSS item two'")"; }
chk_dates() {
  last=$(sql "SELECT count(*) FILTER (WHERE published_at IS NULL) || ' ' || count(*) FILTER (WHERE published_at IS NOT NULL) FROM tt.items WHERE source_id='fx-rss'")
  [ "$last" = '2 2' ] && [ "$(sql "SELECT count(*) FROM tt.items WHERE source_id='fx-rss' AND published_at IS NULL AND title LIKE 'Item with an absurd%'")" = 2 ]
}
leak_dates() { [ "$(n_items fx-rss)" = 4 ] && [ "$(sql "SELECT count(*) FROM tt.items WHERE source_id='fx-rss' AND title LIKE 'Item with an absurd%' AND published_at IS NOT NULL")" = 2 ]; }
chk_cap() { last=$(n_items fx-big); [ "$last" = 200 ]; }
leak_cap() { [ "$(n_items fx-big)" -gt 200 ]; }
chk_no_follow() {
  last=$(fx_log tracker.test ''; fx_log evil.test '')
  [ -z "$last" ] && [ -n "$(fx_log feeds.test /rss.xml)" ]
}
chk_feed_types() {
  last="rss091=$(n_items fx-rss091) atom=$(n_items fx-atom) jsonfeed=$(n_items fx-jsonfeed)"
  [ "$last" = 'rss091=1 atom=2 jsonfeed=2' ] &&
    [ "$(sql "SELECT author FROM tt.items WHERE title='Fixture Atom entry one'")" = Alice ] &&
    [ "$(sql "SELECT canonical_url FROM tt.items WHERE title='Fixture JSON Feed item one'")" = 'https://feeds.test/json/one' ] &&
    [ "$(sql "SELECT count(*) FROM tt.items WHERE title LIKE 'Fixture Atom entry%' AND text_sanitized LIKE '%atom%'")" = 2 ]
}
chk_kev() {
  last=$(sql "SELECT count(*) || ' ' || count(*) FILTER (WHERE title='CVE-2099-0001 – Acme Widget RCE' AND canonical_url='https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2099-0001' AND published_at IS NOT NULL AND published_at < now()) FROM tt.items WHERE source_id='fx-kev'")
  [ "$last" = '3 1' ] && [ "$(n_runs fx-kev not_modified)" -ge 1 ] 2>/dev/null
}
chk_nvd() {
  local k first second sdate edate
  k=$(sha8 "$nvd_key")
  last=$(sql "SELECT count(*) || ' ' || count(*) FILTER (WHERE title='CVE-2099-1001: A heap overflow in Widget.' AND canonical_url='https://nvd.nist.gov/vuln/detail/CVE-2099-1001' AND text_sanitized LIKE '%CVSS 3.1 base score 9.8 (CRITICAL)%') FROM tt.items WHERE source_id='fx-nvd'")
  [ "$last" = '2 1' ] || return 1
  first=$(fx_log nvd.test /rest/json/cves/2.0 | sed -n 1p)
  second=$(fx_log nvd.test /rest/json/cves/2.0 | sed -n 2p)
  last="requests: $(printf '%s' "$first" | cut -c1-200)"
  case $first in *"auth=$k"*lastModStartDate*|*lastModStartDate*"auth=$k"*) ;; *) return 1 ;; esac
  case $first in *resultsPerPage=200*) ;; *) return 1 ;; esac
  edate=$(printf '%s' "$first" | sed -n 's/.*lastModEndDate=\([0-9T:.-]*\).*/\1/p' | cut -c1-19)
  sdate=$(printf '%s' "$second" | sed -n 's/.*lastModStartDate=\([0-9T:.-]*\).*/\1/p' | cut -c1-19)
  last="first window ends $edate, the next starts $sdate"
  [ -n "$edate" ] && [ "$edate" = "$sdate" ] && [ -n "$(sql "SELECT cursor FROM tt.source_state WHERE source_id='fx-nvd'")" ]
}
chk_ghsa() {
  local k
  k=$(sha8 "Bearer $gh_token")
  last=$(sql "SELECT count(*) || ' ' || count(*) FILTER (WHERE canonical_url='https://github.com/advisories/GHSA-aaaa-bbbb-cccc' AND title LIKE 'Prototype pollution in lib-one%CVE-2099-2001%') FROM tt.items WHERE source_id='fx-ghsa'")
  [ "$last" = '2 1' ] && grep -q "auth=$k" <<<"$(fx_log gh.test /advisories)" && grep -q 'ghver=2022-11-28' <<<"$(fx_log gh.test /advisories)" &&
    [ "$(n_runs fx-ghsa not_modified)" -ge 1 ]
}
chk_json() {
  local k
  k=$(sha8 "Bearer $api_token")
  last=$(sql "SELECT count(*) || ' ' || count(*) FILTER (WHERE canonical_url IN ('https://api.test/alerts/1', 'https://api.test/alerts/2', 'http://api.test/alerts/3')) || ' ' || count(*) FILTER (WHERE published_at IS NOT NULL) FROM tt.items WHERE source_id='fx-json'")
  [ "$last" = '3 3 3' ] && ! grep -q 'auth=none' <<<"$(fx_log api.test /v1/alerts)" && grep -q "auth=$k" <<<"$(fx_log api.test /v1/alerts)"
}
chk_bad_feeds() {
  last=$(sql "SELECT (SELECT status || ':' || coalesce(error, '') FROM tt.source_runs WHERE source_id='fx-notfeed' ORDER BY id LIMIT 1) || ' | ' || (SELECT status || ':' || coalesce(error, '') FROM tt.source_runs WHERE source_id='fx-garbage' ORDER BY id LIMIT 1)")
  case $last in
    'error:parse: the response is not a feed the parser can read | error:parse: the response is not valid JSON: '*) ;; *) return 1 ;;
  esac
  [ "$(n_items fx-notfeed)" = 0 ] && [ "$(n_items fx-garbage)" = 0 ] &&
    [ "$(sql "SELECT consecutive_failures >= 1 FROM tt.source_state WHERE source_id='fx-notfeed'")" = t ]
}
chk_no_secret_leak() {
  local v
  # The logs are searched for the secrets and never printed (redact would also
  # hide the very values being looked for).
  local all_logs
  all_logs=$("${compose[@]}" logs --no-color 2>&1)
  for v in "$api_token" "$nvd_key" "$gh_token"; do
    if [ "$(sql "SELECT count(*) FROM tt.source_runs WHERE error LIKE '%$v%'")" != 0 ]; then last='a secret is in tt.source_runs.error'; return 1; fi
    if [ "$(sql "SELECT count(*) FROM tt.items WHERE title LIKE '%$v%' OR text_sanitized LIKE '%$v%'")" != 0 ]; then last='a secret is in tt.items'; return 1; fi
    if [ "$(sql "SELECT count(*) FROM tt.audit_log WHERE detail_json::text LIKE '%$v%' OR target LIKE '%$v%'")" != 0 ]; then last='a secret is in tt.audit_log'; return 1; fi
    if grep -qF -- "$v" "$TT_CONFIG"; then last='a secret is in the config file'; return 1; fi
    if grep -qF -- "$v" <<<"$all_logs"; then last='a secret is in a container log'; return 1; fi
  done
  [ "$(sql "SELECT count(*) FROM tt.source_runs WHERE source_id='fx-json' AND status='error' AND error LIKE '%500%'")" -ge 1 ]
}
leak_secret() { [ "$(sql "SELECT count(*) FROM tt.source_runs WHERE source_id='fx-json' AND status='error' AND error LIKE '%$api_token%'")" -ge 1 ]; }

# Disabling or removing a source stops its polling; its items stay.
scn_disable() {
  {
    src fx-rss feed http://feeds.test/rss.xml 1m false
    src fx-atom feed http://feeds.test/atom.xml
  } | set_sources # fx-big and the rest are removed, fx-rss is disabled
  sleep 2
  rss_before=$(fx_count feeds.test /rss.xml)
  big_before=$(fx_count feeds.test /big.xml)
  kev_before=$(fx_count kev.test /kev.json)
  runs_before=$(n_runs fx-rss)
  sleep 4
  rss_after=$(fx_count feeds.test /rss.xml)
  big_after=$(fx_count feeds.test /big.xml)
  kev_after=$(fx_count kev.test /kev.json)
  runs_after=$(n_runs fx-rss)
}
chk_disable() {
  last="disabled fx-rss: requests $rss_before -> $rss_after, runs $runs_before -> $runs_after; removed fx-big: $big_before -> $big_after; removed fx-kev: $kev_before -> $kev_after"
  [ "$rss_before" = "$rss_after" ] && [ "$runs_before" = "$runs_after" ] && [ "$big_before" = "$big_after" ] && [ "$kev_before" = "$kev_after" ] &&
    [ "$(n_items fx-rss)" -ge 1 ] && [ "$(n_items fx-big)" = 200 ] && [ "$(n_items fx-kev)" = 3 ]
}
leak_disable() { [ "$rss_after" -gt "$rss_before" ] && [ "$runs_after" -gt "$runs_before" ]; }

# ── Scenario: scheduler timing ────────────────────────────────────────────
# $scale makes 1m = 250 ms: jitter ±10% is 225..275 ms, backoff after the n-th
# failure is 500, 1000, then 2000 ms (the cap, 8 × interval).

scn_timing() { # SERIES-ONLY?
  reset_state
  : >"$scratch/jitter.txt" "$scratch/series.txt" "$scratch/health.txt" "$scratch/recovery.txt" "$scratch/ra.txt" "$scratch/cap.txt"
  if [ "${1-}" != series-only ]; then
    # Jitter: many runs of eight healthy sources.
    {
      for i in 1 2 3 4 5 6 7 8; do src "fx-j$i" feed "http://flaky.test/flaky/j$i.xml"; done
    } | set_sources
    sleep 16
    set_sources_none
    sleep 2
    sql "SELECT round(extract(epoch FROM next_run_at - finished_at) * 1000, 2) FROM tt.source_runs WHERE source_id LIKE 'fx-j%' AND status='ok'" >"$scratch/jitter.txt"
    reset_state
  fi
  # Failures: the fixture answers 500 until told otherwise.
  fx_mode flaky.test /flaky/f1.xml 500
  src fx-fail feed http://flaky.test/flaky/f1.xml | set_sources
  local deadline=$((SECONDS + 45)) f h last_obs=
  while [ "$SECONDS" -lt "$deadline" ]; do
    read -r f h < <(sql "SELECT consecutive_failures, health FROM tt.source_state WHERE source_id='fx-fail'" | tr '|' ' ')
    if [ -n "$f" ] && [ "$f $h" != "$last_obs" ]; then printf '%s %s\n' "$f" "$h" >>"$scratch/health.txt"; last_obs="$f $h"; fi
    [ "${f:-0}" -ge 11 ] && break
    sleep 0.1
  done
  sql "SELECT round(extract(epoch FROM next_run_at - finished_at) * 1000) FROM tt.source_runs WHERE source_id='fx-fail' AND status='error' ORDER BY id" >"$scratch/series.txt"
  # Recovery.
  fx_mode flaky.test /flaky/f1.xml 0
  deadline=$((SECONDS + 40))
  while [ "$SECONDS" -lt "$deadline" ]; do
    read -r f h < <(sql "SELECT consecutive_failures, health FROM tt.source_state WHERE source_id='fx-fail'" | tr '|' ' ')
    printf '%s %s\n' "$f" "$h" >"$scratch/recovery.txt"
    [ "$f" = 0 ] && break
    sleep 0.2
  done
  set_sources_none
  [ "${1-}" = series-only ] && return 0
  # Retry-After on a 429.
  fx_mode flaky.test /flaky/r1.xml 429 3
  src fx-429 feed http://flaky.test/flaky/r1.xml | set_sources
  poll 20 bash -c "[ \"\$(curl -s --noproxy '*' 'http://127.0.0.1:$ctl_port/ctl/log?host=flaky.test&path=/flaky/r1.xml' | grep -c .)\" -ge 1 ]"
  sleep 1
  sql "SELECT status || ' ' || http_status || ' ' || round(extract(epoch FROM next_run_at - finished_at) * 1000) FROM tt.source_runs WHERE source_id='fx-429' ORDER BY id LIMIT 1" >"$scratch/ra.txt"
  set_sources_none
  sleep 1
  # Per-host cap: six sources on one host. The fixture holds every request to
  # cap.test until three are waiting at once (or 12 s pass), so whether three
  # ever overlap is read from the fixture, not from a guessed delay.
  fx_barrier cap.test 3 12000
  {
    for i in 1 2 3 4 5 6; do src "fx-cap$i" feed "http://cap.test/cap/$i.xml"; done
  } | set_sources
  fx_barrier_wait cap.test 40 >"$scratch/cap.barrier"
  fx_maxconc cap.test >"$scratch/cap.txt"
  set_sources_none
  sleep 3
}
# stats FILE: "n min max" of a column of numbers.
stats() { awk 'NR==1{mn=$1;mx=$1} {n++; if($1<mn)mn=$1; if($1>mx)mx=$1} END{printf "%d %s %s", n, mn, mx}' "$1"; }
chk_jitter_bounds() { local n mn mx; read -r n mn mx <<<"$(stats "$scratch/jitter.txt")"; last="n=$n min=$mn max=$mx ms (want 225..275)"; [ "$n" -ge 60 ] && awk -v a="$mn" -v b="$mx" 'BEGIN{exit !(a>=224 && b<=276)}'; }
chk_jitter_spread() { local n mn mx; read -r n mn mx <<<"$(stats "$scratch/jitter.txt")"; last="n=$n min=$mn max=$mx ms"; [ "$n" -ge 60 ] && awk -v a="$mn" -v b="$mx" 'BEGIN{exit !(b-a>=30)}'; }
leak_jitter_none() { local n mn mx; read -r n mn mx <<<"$(stats "$scratch/jitter.txt")"; [ "$n" -ge 60 ] && awk -v a="$mn" -v b="$mx" 'BEGIN{exit !(b-a<0.5)}'; }
leak_jitter_wide() { local n mn mx; read -r n mn mx <<<"$(stats "$scratch/jitter.txt")"; [ "$n" -ge 60 ] && awk -v a="$mn" -v b="$mx" 'BEGIN{exit !(a<215 || b>285)}'; }
chk_backoff() {
  last=$(tr '\n' ' ' <"$scratch/series.txt")
  # Jitter first, then the cap: the 1st and 2nd failures are 500 and 1000 ms
  # ±10%; from the 3rd on the delay is 2000 ms ±10% cut to 2000 ms, so it is
  # never above the cap (8 × interval) and never below 90% of it.
  [ "$(wc -l <"$scratch/series.txt")" -ge 6 ] && awk '{
    if (NR==1) {lo=449; hi=551} else if (NR==2) {lo=899; hi=1101} else {lo=1799; hi=2000}
    if ($1 < lo || $1 > hi) bad=1} END{exit bad}' "$scratch/series.txt"
}
leak_jittercap() { [ "$(wc -l <"$scratch/series.txt")" -ge 6 ] && awk 'NR>=3 && $1 > 2000 {found=1} END{exit !found}' "$scratch/series.txt"; }
leak_nobackoff() { [ "$(wc -l <"$scratch/series.txt")" -ge 6 ] && awk '{if ($1 > 300) bad=1} END{exit bad}' "$scratch/series.txt"; }
leak_nocap() { [ "$(wc -l <"$scratch/series.txt")" -ge 4 ] && awk 'NR>=4 && $1 > 2300 {found=1} END{exit !found}' "$scratch/series.txt"; }
chk_unhealthy() {
  last=$(tr '\n' ';' <"$scratch/health.txt")
  awk '$1>=10 && $2=="unhealthy" {late=1} $1<10 && $2=="unhealthy" {early=1} END{exit !(late && !early)}' "$scratch/health.txt"
}
leak_unhealthy() { awk '$1>=10 && $2!="unhealthy" {found=1} END{exit !found}' "$scratch/health.txt"; }
chk_recovery() { last=$(cat "$scratch/recovery.txt"); [ "$last" = '0 healthy' ]; }
leak_norecover() { [ "$(cat "$scratch/recovery.txt")" = '0 unhealthy' ]; }
chk_retry_after() {
  last=$(cat "$scratch/ra.txt")
  case $last in 'rate_limited 429 '*) ;; *) return 1 ;; esac
  awk -v d="${last##* }" 'BEGIN{exit !(d>=2990 && d<=3600)}'
}
leak_retry_after() { local d; d=$(awk '{print $NF}' "$scratch/ra.txt"); [ -n "$d" ] && awk -v d="$d" 'BEGIN{exit !(d>0 && d<1500)}'; }
# With the cap, only two requests ever reach the fixture together: the barrier of
# three must TIME OUT with exactly two waiting (a barrier that never filled, not
# one that was never armed), and no more than two were ever open.
chk_host_cap() {
  last="barrier of 3: $(cat "$scratch/cap.barrier"); most open at once: $(cat "$scratch/cap.txt")"
  [ "$(cat "$scratch/cap.barrier")" = 'timedout 2' ] && [ "$(cat "$scratch/cap.txt")" = 2 ]
}
# Without it, three arrive together and the barrier opens; a timeout here is a
# failed setup, not a pass.
leak_host_cap() {
  last="barrier of 3: $(cat "$scratch/cap.barrier"); most open at once: $(cat "$scratch/cap.txt")"
  case $(cat "$scratch/cap.barrier") in released\ [3-9]*) ;; *) return 1 ;; esac
  [ "$(cat "$scratch/cap.txt")" -gt 2 ] 2>/dev/null
}

# ── Scenario: the web API (add/update/enable/disable/delete, Poll now) ─────

scn_api() {
  reset_state
  api_before=$(cfg_hash)
  api POST /api/sources '{"id":"fx-api","name":"API added","type":"feed","url":"http://feeds.test/rss091.xml","enabled":true,"interval":"1m","tags":["e2e"],"trust":3}'
  add_code=$api_code
  poll 30 items_are fx-api 1 || true
  api_after_add=$(cfg_hash)
  api POST /api/sources '{"id":"fx-bad","name":"x","type":"feed","url":"http://feeds.test/rss.xml","enabled":true,"interval":"30s","trust":3}'
  bad_interval_code=$api_code
  bad_interval_body=$last
  api POST /api/sources '{"id":"fx-plain","name":"x","type":"json-api","url":"http://api.test/v1/alerts","enabled":false,"interval":"1m","trust":3,"auth":{"header":"Authorization","value":"Bearer {{secret}}","secret":"hunter2-plain-value"},"mapping":{"items":"$.data[*]","title":"$.headline","link":"$.url"}}'
  plain_code=$api_code
  api POST /api/sources '{"id":"fx-api","name":"again","type":"feed","url":"http://feeds.test/rss091.xml","enabled":true,"interval":"1m","trust":3}'
  dup_code=$api_code
  api_after_rejects=$(cfg_hash)
  api POST /api/sources "{\"id\":\"fx-apijson\",\"name\":\"API json\",\"type\":\"json-api\",\"url\":\"http://api.test/v1/alerts\",\"enabled\":true,\"interval\":\"1m\",\"trust\":3,\"auth\":{\"header\":\"Authorization\",\"value\":\"Bearer {{secret}}\",\"secret\":\"file:///run/secrets/src_api_token\"},\"mapping\":{\"items\":\"\$.data[*]\",\"title\":\"\$.headline\",\"link\":\"\$.url\",\"published\":\"\$.published_at\",\"body\":\"\$.description\"}}"
  addjson_code=$api_code
  poll 30 items_are fx-apijson 3 || true
  api PUT /api/sources/fx-api '{"id":"fx-api","name":"API renamed","type":"feed","url":"http://feeds.test/rss091.xml","enabled":true,"interval":"2m","tags":["e2e","renamed"],"trust":4}'
  put_code=$api_code
  put_in_file=$(grep -c 'name: API renamed' "$TT_CONFIG")
  api GET /api/sources
  list_body=$last
  # Disable stops polling, enable resumes.
  api POST /api/sources/fx-api/disable '{}'
  disable_code=$api_code
  sleep 1.5
  req_a=$(fx_count feeds.test /rss091.xml)
  sleep 3
  req_b=$(fx_count feeds.test /rss091.xml)
  api POST /api/sources/fx-api/enable '{}'
  enable_code=$api_code
  poll 20 bash -c "[ \"\$(curl -s --noproxy '*' 'http://127.0.0.1:$ctl_port/ctl/log?host=feeds.test&path=/rss091.xml' | grep -c .)\" -gt $req_b ]" || true
  req_c=$(fx_count feeds.test /rss091.xml)
  items_before_delete=$(n_items fx-api)
  api DELETE /api/sources/fx-api
  delete_code=$api_code
  sleep 2
  req_d=$(fx_count feeds.test /rss091.xml)
  sleep 3
  req_e=$(fx_count feeds.test /rss091.xml)
  api DELETE /api/sources/fx-api
  delete_again_code=$api_code
  # Poll now: a source whose own interval is a week (42 minutes here).
  api POST /api/sources '{"id":"fx-slow","name":"slow","type":"feed","url":"http://feeds.test/atom.xml","enabled":true,"interval":"7d","trust":3}'
  poll 20 slow_ran_once || true
  slow_runs_before=$(n_runs fx-slow)
  sleep 2
  slow_runs_idle=$(n_runs fx-slow)
  api POST /api/sources/fx-slow/poll '{}'
  poll_code=$api_code
  poll 15 slow_ran_again || true
  slow_runs_after=$(n_runs fx-slow)
  api POST /api/sources/nope/poll '{}'
  poll_missing_code=$api_code
  api POST /api/sources/fx-slow/disable '{}'
  api POST /api/sources/fx-slow/poll '{}'
  poll_disabled_code=$api_code
  api_anon POST /api/sources/fx-slow/poll '{}'
  poll_anon_code=$api_code
  api_anon GET /api/sources
  list_anon_code=$api_code
  # Without the CSRF header the endpoints must refuse.
  api_before_csrf=$(cfg_hash)
  api_nocsrf POST /api/sources '{"id":"fx-csrf","name":"csrf","type":"feed","url":"http://feeds.test/rss091.xml","enabled":false,"interval":"1m","trust":3}'
  csrf_code=$api_code
  api_after_csrf=$(cfg_hash)
}
slow_ran_once() { [ "$(n_runs fx-slow)" -ge 1 ]; }
slow_ran_again() { [ "$(n_runs fx-slow)" -gt "$slow_runs_idle" ]; }

chk_api_add() {
  last="add=$add_code items=$(n_items fx-api)"
  [ "$add_code" = 200 ] && [ "$api_before" != "$api_after_add" ] && grep -q 'id: fx-api' "$TT_CONFIG" && [ "$(n_items fx-api)" = 1 ] &&
    [ "$(sql "SELECT count(*) FROM tt.config_versions WHERE origin='ui' AND file_hash IS NOT NULL")" -ge 1 ] &&
    [ "$(sql "SELECT count(*) FROM tt.audit_log WHERE action='source.add' AND target='fx-api'")" = 1 ]
}
chk_api_rejects() {
  last="bad interval=$bad_interval_code plain secret=$plain_code duplicate=$dup_code body=$bad_interval_body"
  [ "$bad_interval_code" = 422 ] && [ "$plain_code" = 400 ] && [ "$dup_code" = 409 ] && [ "$api_after_add" = "$api_after_rejects" ] &&
    ! grep -q 'hunter2-plain-value' "$TT_CONFIG" && ! grep -q 'fx-bad' "$TT_CONFIG" &&
    case $bad_interval_body in *'sources['*'.interval'*) true ;; *) false ;; esac &&
    [ "$(sql "SELECT count(*) FROM tt.audit_log WHERE detail_json::text LIKE '%hunter2%'")" = 0 ]
}
chk_api_auth_source() {
  last="add json=$addjson_code items=$(n_items fx-apijson)"
  [ "$addjson_code" = 200 ] && [ "$(n_items fx-apijson)" = 3 ] && grep -q 'secret: file:///run/secrets/src_api_token' "$TT_CONFIG" && ! grep -qF -- "$api_token" "$TT_CONFIG"
}
chk_api_update() {
  last="put=$put_code"
  [ "$put_code" = 200 ] && [ "$put_in_file" = 1 ] || { last="put=$put_code, edit in the file: $put_in_file"; return 1; }
  last=$(printf '%s' "$list_body" | python3 -c '
import json, sys
d = {s["id"]: s for s in json.load(sys.stdin)["sources"]}
s = d["fx-api"]
want = [s["name"] == "API renamed", s["interval"] == "2m", s["trust"] == 4, "renamed" in s["tags"], (s.get("state") or {}).get("health") == "healthy", d["fx-apijson"]["auth"]["secret"] == {"set": True, "kind": "file"}]
print(want)
sys.exit(0 if all(want) else 1)' 2>&1)
}
chk_api_toggle() {
  last="disable=$disable_code requests $req_a -> $req_b while disabled, enable=$enable_code -> $req_c after"
  [ "$disable_code" = 200 ] && [ "$enable_code" = 200 ] && [ "$req_a" = "$req_b" ] && [ "$req_c" -gt "$req_b" ]
}
chk_api_delete() {
  last="delete=$delete_code again=$delete_again_code requests $req_d -> $req_e, items $items_before_delete -> $(n_items fx-api)"
  [ "$delete_code" = 200 ] && [ "$delete_again_code" = 404 ] && ! grep -q 'id: fx-api$' "$TT_CONFIG" && [ "$req_d" = "$req_e" ] &&
    [ "$items_before_delete" = 1 ] && [ "$(n_items fx-api)" = 1 ]
}
chk_poll_now() {
  last="poll=$poll_code runs idle=$slow_runs_idle after=$slow_runs_after missing=$poll_missing_code disabled=$poll_disabled_code anon=$poll_anon_code list anon=$list_anon_code"
  [ "$poll_code" = 202 ] && [ "$slow_runs_before" = "$slow_runs_idle" ] && [ "$slow_runs_after" -gt "$slow_runs_idle" ] &&
    [ "$(sql "SELECT count(*) FROM tt.poll_requests")" = 0 ] &&
    [ "$poll_missing_code" = 404 ] && [ "$poll_disabled_code" = 409 ] && { [ "$poll_anon_code" = 401 ] || [ "$poll_anon_code" = 403 ]; } && [ "$list_anon_code" = 401 ] &&
    [ "$(sql "SELECT count(*) FROM tt.audit_log WHERE action='source.poll' AND target='fx-slow'")" -ge 1 ]
}
chk_csrf() {
  last="no CSRF header: $csrf_code"
  [ "$csrf_code" = 403 ] && [ "$api_before_csrf" = "$api_after_csrf" ] && ! grep -q fx-csrf "$TT_CONFIG"
}
leak_csrf() { [ "$csrf_code" = 200 ] && grep -q fx-csrf "$TT_CONFIG"; }

# ── Scenario: trust (credentials go only where they belong) ───────────────
# nvd.test and gh.test stand in for the two official API origins (the worker's
# TT_E2E_OFFICIAL_*); they get the integration keys. nvd2.test and gh2.test are
# "mirrors": a source with another url gets no integration key. A source's own
# auth header goes to its own url only, never on to another origin by redirect.

seen_req() { [ -n "$(fx_log "$1" "$2")" ]; }
# creds_to HOST [PATH]: the fixture saw a request to HOST that carried a credential.
# False when it saw no request at all (an empty log has no credential in it).
creds_to() { [ "$(fx_log "$1" "${2-}" | grep -c 'auth=[0-9a-f]')" -gt 0 ]; }
# auth_to HOST PATH TAG: ... carrying this particular credential (its short hash).
auth_to() { grep -q "auth=$3" <<<"$(fx_log "$1" "$2")"; }
scn_trust() {
  reset_state
  fx_mode api.test /redir.json 302 0 0 http://sink.test/sink.json
  {
    src fx-nvd-official nvd-cve http://nvd.test/rest/json/cves/2.0
    src fx-nvd-mirror nvd-cve http://nvd2.test/rest/json/cves/2.0
    src fx-gh-official github-advisories http://gh.test/advisories
    src fx-gh-mirror github-advisories http://gh2.test/advisories
    # A custom header (X-Api-Key): net/http itself would drop an Authorization
    # header on a redirect to another host, but not this one.
    src_json_at fx-redir http://api.test/redir.json src_api_token X-Api-Key '{{secret}}'
  } | set_sources
  poll 40 trust_seen || true
  sleep 2
}
trust_seen() { seen_req nvd.test /rest/json/cves/2.0 && seen_req nvd2.test /rest/json/cves/2.0 && seen_req gh.test /advisories && seen_req gh2.test /advisories && seen_req api.test /redir.json && seen_req sink.test /sink.json; }
chk_trust_keys() {
  local k_nvd k_gh
  k_nvd=$(sha8 "$nvd_key")
  k_gh=$(sha8 "Bearer $gh_token")
  last="official: nvd $(fx_log nvd.test '' | grep -c "auth=$k_nvd")/$(fx_count nvd.test '') with the key, github $(fx_log gh.test '' | grep -c "auth=$k_gh")/$(fx_count gh.test '') with the token; mirrors: nvd2 $(fx_count nvd2.test '') requests, gh2 $(fx_count gh2.test '') requests, with a credential: $(fx_log nvd2.test '' | grep -vc 'auth=none')+$(fx_log gh2.test '' | grep -vc 'auth=none')"
  trust_seen &&
    auth_to nvd.test '' "$k_nvd" && auth_to gh.test '' "$k_gh" &&
    ! creds_to nvd2.test && ! creds_to gh2.test &&
    grep -q 'ghver=2022-11-28' <<<"$(fx_log gh2.test '')"
}
leak_trust_keys() { creds_to nvd2.test && creds_to gh2.test; }
chk_trust_redirect() {
  last="api.test (the configured url): $(fx_log api.test /redir.json | grep -vc 'auth=none') requests with the auth header; sink.test (redirect target): $(fx_count sink.test '') requests, $(fx_log sink.test '' | grep -vc 'auth=none') with a credential"
  creds_to api.test /redir.json && seen_req sink.test /sink.json && ! creds_to sink.test
}
leak_trust_redirect() { creds_to sink.test; }
# The client itself, on redirects between schemes, ports and hosts (https to
# http on the very same host name included): a small in-container proof with
# local servers, since the stack's fixture speaks plain http.
chk_redirect_proof() {
  local out rc
  out=$(docker exec "$worker_id" /threattracker egress-redirect-proof 2>&1)
  rc=$?
  last=$out
  [ "$rc" = 0 ] && [ "$(grep -c '^PASS' <<<"$out")" = 7 ] && ! grep -q '^FAIL' <<<"$out"
}
leak_redirect_proof() {
  local out
  out=$(docker run --rm --name "$project-proof" --network none -e TT_E2E_BREAK=redirect-creds "$project-broken:local" egress-redirect-proof 2>&1)
  last=$out
  grep -q '^FAIL https to http on the same host' <<<"$out"
}
# One host form for the wire, the bucket and the origin check: the same proof
# against a build that folds case before the IDNA conversion (the old order).
leak_hostorder() {
  local out
  out=$(docker run --rm --name "$project-proof" --network none -e TT_E2E_BREAK=host-order "$project-broken:local" egress-redirect-proof 2>&1)
  last=$out
  grep -q '^FAIL dotted capital I host (wire name differs' <<<"$out" && grep -q '^FAIL dotted capital I host: same bucket' <<<"$out"
}

# ── Scenario: a credential is bound to the origin written inside its secret ─
# The secret is "<origin> <credential>". A compromised web can edit the config:
# change a login source's url, add a source that reuses its secret reference, or
# point a source at an integration's reference. None may make the worker send the
# credential anywhere but the origin inside the secret.

has_cred() { creds_to "$@"; }
bind_tag() { sha8 "Bearer $api_token"; }
last_error() { sql "SELECT error FROM tt.source_runs WHERE source_id='$1' AND status='error' ORDER BY id DESC LIMIT 1"; }
bind_first_done() { [ "$(n_items fx-bind-ok)" = 3 ] && [ "$(n_runs fx-bind-mv error)" -ge 1 ] && [ "$(n_runs fx-bind-int error)" -ge 1 ] && [ "$(n_runs fx-bind-gh error)" -ge 1 ]; }
bind_changed() { [ "$(n_runs fx-bind-ok error)" -ge 1 ]; }
scn_binding() {
  reset_state
  {
    src_json_at fx-bind-ok http://api.test/v1/alerts src_api_token
    src_json_at fx-bind-mv http://api2.test/v1/alerts src_api_token
    src_json_at fx-bind-int http://nvd.test/v1/alerts src_nvd_key
    src_json_at fx-bind-gh http://gh.test/v1/alerts src_gh_token
  } | set_sources
  poll 40 bind_first_done || true
  sleep 1
  bind_ok_items=$(n_items fx-bind-ok)
  bind_ok_hits=$(fx_log api.test /v1/alerts | grep -c "auth=$(bind_tag)")
  # (a) the "web" rewrites the login source's url, keeping its secret reference.
  {
    src_json_at fx-bind-ok http://api3.test/v1/alerts src_api_token
    src_json_at fx-bind-mv http://api2.test/v1/alerts src_api_token
    src_json_at fx-bind-int http://nvd.test/v1/alerts src_nvd_key
    src_json_at fx-bind-gh http://gh.test/v1/alerts src_gh_token
  } | set_sources
  poll 40 bind_changed || true
  sleep 2
}
chk_bind_normal() {
  last="items=$bind_ok_items requests to api.test carrying the credential=$bind_ok_hits"
  [ "$bind_ok_items" = 3 ] && [ "$bind_ok_hits" -ge 1 ]
}
chk_bind_changed() {
  last="api3.test requests=$(fx_count api3.test /v1/alerts) with a credential=$(fx_log api3.test /v1/alerts | grep -vc 'auth=none'); run error: $(last_error fx-bind-ok)"
  ! has_cred api3.test /v1/alerts && [ "$(last_error fx-bind-ok)" = auth_origin_mismatch ]
}
chk_bind_reuse() {
  last="api2.test requests=$(fx_count api2.test /v1/alerts) with a credential=$(fx_log api2.test /v1/alerts | grep -vc 'auth=none'); run error: $(last_error fx-bind-mv); items=$(n_items fx-bind-mv)"
  ! has_cred api2.test /v1/alerts && [ "$(last_error fx-bind-mv)" = auth_origin_mismatch ] && [ "$(n_items fx-bind-mv)" = 0 ]
}
chk_bind_integration() {
  last="nvd.test/v1/alerts with a credential=$(fx_log nvd.test /v1/alerts | grep -vc 'auth=none'), gh.test/v1/alerts=$(fx_log gh.test /v1/alerts | grep -vc 'auth=none'); errors: $(last_error fx-bind-int) / $(last_error fx-bind-gh)"
  ! has_cred nvd.test /v1/alerts && ! has_cred gh.test /v1/alerts &&
    [ "$(last_error fx-bind-int)" = auth_origin_mismatch ] && [ "$(last_error fx-bind-gh)" = auth_origin_mismatch ]
}
chk_bind_nothing_stored() {
  # The run records the fixed category only: no origin, no credential, no key.
  local bad=0 v
  for v in "$api_token" "$nvd_key" "$gh_token" 'http://api'; do
    [ "$(sql "SELECT count(*) FROM tt.source_runs WHERE position('$v' in coalesce(error, '')) > 0")" = 0 ] || bad=1
  done
  last="distinct run errors: $(sql "SELECT string_agg(DISTINCT error, '|') FROM tt.source_runs WHERE status='error'")"
  [ "$bad" = 0 ]
}
leak_bind() {
  last="api3.test with a credential=$(fx_log api3.test /v1/alerts | grep -vc 'auth=none'), api2.test=$(fx_log api2.test /v1/alerts | grep -vc 'auth=none'), nvd.test/v1/alerts=$(fx_log nvd.test /v1/alerts | grep -vc 'auth=none')"
  has_cred api3.test /v1/alerts && has_cred api2.test /v1/alerts && has_cred nvd.test /v1/alerts
}

# A source-bound secret ("<origin> <credential>") may go only to the origin written
# in it. A compromised web can point integrations.nvd.api_key and
# integrations.github.token at one; the worker must then send the official API
# hosts nothing (no apiKey, no Authorization) and log one warning per integration.
set_sources_bound_int() { # sources on stdin; both integrations use the bound source secret
  {
    cat "$scratch/init.yaml"
    printf 'integrations:\n  nvd:\n    enabled: true\n    api_key: file:///run/secrets/src_api_token\n'
    printf '  github:\n    enabled: true\n    token: file:///run/secrets/src_api_token\n'
    printf 'sources:\n'
    cat
  } >"$scratch/config/.new" && chmod 0644 "$scratch/config/.new" && mv "$scratch/config/.new" "$TT_CONFIG"
}
bound_int_warned() { # both warnings are in the worker log
  local l
  l=$(docker logs "$worker_id" 2>&1)
  grep -Eq 'source-bound secret.*integration"?[=:]"?nvd' <<<"$l" && grep -Eq 'source-bound secret.*integration"?[=:]"?github' <<<"$l"
}
bound_int_seen() { seen_req nvd.test /rest/json/cves/2.0 && seen_req gh.test /advisories && bound_int_warned; }
scn_intbound() {
  reset_state
  {
    src fx-nvd-official nvd-cve http://nvd.test/rest/json/cves/2.0
    src fx-gh-official github-advisories http://gh.test/advisories
  } | set_sources_bound_int
  poll 40 bound_int_seen || true
  sleep 2
}
chk_bind_int_key() {
  local logs
  logs=$(docker logs "$worker_id" 2>&1)
  last="nvd.test requests=$(fx_count nvd.test /rest/json/cves/2.0) with a credential=$(fx_log nvd.test /rest/json/cves/2.0 | grep -vc 'auth=none'); gh.test requests=$(fx_count gh.test /advisories) with a credential=$(fx_log gh.test /advisories | grep -vc 'auth=none'); warnings: nvd=$(grep -Ec 'source-bound secret.*integration"?[=:]"?nvd' <<<"$logs") github=$(grep -Ec 'source-bound secret.*integration"?[=:]"?github' <<<"$logs")"
  seen_req nvd.test /rest/json/cves/2.0 && seen_req gh.test /advisories &&
    ! creds_to nvd.test && ! creds_to gh.test && bound_int_warned &&
    ! grep -qF "$api_token" <<<"$logs" && ! grep -qF 'http://api.test' <<<"$logs"
}
leak_bind_int_key() { creds_to nvd.test && creds_to gh.test; }

# The paste flow: the seal endpoint builds "<origin of the source's url> <key>"
# itself, so the operator pastes only the key.
set_url_in_config() { # FROM TO
  python3 - "$TT_CONFIG" "$1" "$2" <<'PY' >"$scratch/config/.new" && chmod 0644 "$scratch/config/.new" && mv "$scratch/config/.new" "$TT_CONFIG"
import sys
raw = open(sys.argv[1]).read()
assert sys.argv[2] in raw
sys.stdout.write(raw.replace(sys.argv[2], sys.argv[3]))
PY
}
seal_done() { [ "$(n_items fx-seal)" = 3 ]; }
scn_seal() {
  reset_state
  # The reference is a placeholder; sealing replaces it, so the value (origin
  # and key) lives only inside the ciphertext.
  src_json_at fx-seal http://api.test/v1/alerts src_short1 | set_sources
  sleep 2
  sql "UPDATE tt.sessions SET reauth_at = now()" >/dev/null # the seal endpoint wants a recent re-authentication
  api POST /api/secrets/seal "{\"path\":\"sources[0].auth.secret\",\"value\":\"$api_token\"}"
  seal_code=$api_code
  poll 40 seal_done || true
  seal_items=$(n_items fx-seal)
  seal_hits=$(fx_log api.test /v1/alerts | grep -c "auth=$(bind_tag)")
  seal_cfg_sealed=$(grep -c 'secret: sealed:v1:' "$TT_CONFIG")
  seal_cfg_plain=$(grep -cF -e "$api_token" -e 'http://api.test ' "$TT_CONFIG")
  seal_first_error=$(last_error fx-seal)
  # The same sealed secret, but the url is rewritten to another host.
  set_url_in_config 'url: http://api.test/v1/alerts' 'url: http://api3.test/v1/alerts'
  poll 40 seal_moved || true
  sleep 1
}
seal_moved() { [ "$(sql "SELECT count(*) FROM tt.source_runs WHERE source_id='fx-seal' AND status='error' AND error='auth_origin_mismatch'")" -ge 1 ]; }
chk_seal() {
  last="seal HTTP $seal_code; items=$seal_items; requests with the credential=$seal_hits; sealed refs in the file=$seal_cfg_sealed; plain key or origin in the file=$seal_cfg_plain; then url moved to api3.test: requests with a credential=$(fx_log api3.test /v1/alerts | grep -vc 'auth=none'), last error=$(last_error fx-seal)"
  [ "$seal_code" = 200 ] && [ "$seal_items" = 3 ] && [ "$seal_hits" -ge 1 ] && [ "$seal_cfg_sealed" = 1 ] && [ "$seal_cfg_plain" = 0 ] &&
    ! has_cred api3.test /v1/alerts && [ "$(last_error fx-seal)" = auth_origin_mismatch ]
}
# The broken build seals the bare key: the worker finds no origin and refuses.
leak_seal() {
  last="seal HTTP $seal_code; items=$seal_items; error=$seal_first_error; sealed refs=$seal_cfg_sealed"
  [ "$seal_code" = 200 ] && [ "$seal_items" = 0 ] && [ "$seal_first_error" = auth_origin_mismatch ] && [ "$seal_cfg_sealed" = 1 ]
}

# ── Scenario: short secrets and hostile error text ────────────────────────
# The fixture answers an authenticated request with an error and repeats the
# credential it was sent in the body and a header (a bad status) or in the
# Content-Type (a wrong type). The credentials are 1, 2 and 3 bytes long.

scn_redact() {
  reset_state
  {
    for n in 1 2 3; do
      src_json_at "fx-echos$n" http://api.test/echo-status.json "src_short$n"
      src_json_at "fx-echot$n" http://api.test/echo-type.json "src_short$n"
    done
  } | set_sources
  poll 40 redact_runs || true
  sleep 1
  api GET /api/sources
  cp "$scratch/api.out" "$scratch/redact-api.out"
}
redact_runs() { [ "$(sql "SELECT count(DISTINCT source_id) FROM tt.source_runs WHERE source_id LIKE 'fx-echo%' AND status='error'")" = 6 ]; }
chk_redact() {
  local v w_logs
  w_logs=$(docker logs "$worker_id" 2>&1; docker logs "$web_id" 2>&1)
  last="stored: $(sql "SELECT DISTINCT error FROM tt.source_runs WHERE source_id LIKE 'fx-echo%' AND status='error' ORDER BY 1" | tr '\n' '|')"
  redact_runs || return 1
  for v in "$short1" "$short2" "$short3"; do
    [ "$(sql "SELECT count(*) FROM tt.source_runs WHERE position('$v' in coalesce(error, '')) > 0")" = 0 ] || { last="the $(printf '%s' "$v" | wc -c | tr -d ' ')-byte credential is in tt.source_runs"; return 1; }
    ! grep -qF -- "$v" "$scratch/redact-api.out" || { last="a short credential is in the API listing"; return 1; }
    ! grep -qF -- "$v" <<<"$w_logs" || { last="a short credential is in a worker or web log"; return 1; }
  done
  # Fixed categories, not what the server said.
  [ "$(sql "SELECT string_agg(DISTINCT error, '|') FROM tt.source_runs WHERE source_id LIKE 'fx-echos%' AND status='error'")" = 'http_status: HTTP 500' ] &&
    [ "$(sql "SELECT string_agg(DISTINCT error, '|') FROM tt.source_runs WHERE source_id LIKE 'fx-echot%' AND status='error'")" = content_type ]
}
leak_redact() { [ "$(sql "SELECT count(*) FROM tt.source_runs WHERE source_id LIKE 'fx-echot%' AND position('x-echo-$short1' in coalesce(error, '')) > 0")" -ge 1 ]; }

# ── Scenario: dedupe (alternate URLs, whole-text content hash, parameters) ─

scn_dedupe2() {
  reset_state
  src fx-alta feed http://feeds.test/alt-a.xml | set_sources
  poll 30 items_are fx-alta 1 || true
  {
    src fx-alta feed http://feeds.test/alt-a.xml
    src fx-altb feed http://feeds.test/alt-b.xml
    src fx-long feed http://feeds.test/long.xml
    src fx-query feed http://feeds.test/query.xml
    src fx-query2 feed http://feeds.test/query2.xml
    src fx-query3 feed http://feeds.test/query3.xml
    src fx-hostcase feed http://feeds.test/host.xml
  } | set_sources
  poll 40 dedupe2_runs || true
  alt_urls_first=$(sql "SELECT count(*) FROM tt.item_urls")
  # The second URL's story is rewritten; its next fetches must still match by URL.
  ctl -X POST "http://127.0.0.1:$ctl_port/ctl/alt?v=2" >/dev/null
  local before
  before=$(fx_count feeds.test /alt-b.xml)
  poll 20 bash -c "[ \"\$(curl -s --noproxy '*' 'http://127.0.0.1:$ctl_port/ctl/log?host=feeds.test&path=/alt-b.xml' | grep -c .)\" -ge $((before + 3)) ]" || true
  sleep 1
}
dedupe2_runs() { [ "$(n_runs fx-altb ok)" -ge 1 ] && [ "$(n_runs fx-long ok)" -ge 1 ] && [ "$(n_runs fx-query ok)" -ge 1 ] && [ "$(n_runs fx-query2 ok)" -ge 1 ] && [ "$(n_runs fx-query3 ok)" -ge 1 ] && [ "$(n_runs fx-hostcase ok)" -ge 1 ]; }
chk_alt_url() {
  last="alt.test items=$(sql "SELECT count(*) FROM tt.items WHERE canonical_url LIKE 'https://alt.test/%'") alternate URLs recorded=$(sql "SELECT count(*) FROM tt.item_urls") (before the rewrite: $alt_urls_first)"
  [ "$alt_urls_first" = 1 ] &&
    [ "$(sql "SELECT count(*) FROM tt.items WHERE canonical_url LIKE 'https://alt.test/%'")" = 1 ] &&
    [ "$(sql "SELECT count(*) FROM tt.items WHERE title LIKE 'Alt story%'")" = 1 ] &&
    [ "$(sql "SELECT count(*) FROM tt.item_urls")" = 1 ] &&
    [ "$(sql "SELECT count(*) FROM tt.item_sources WHERE source_id='fx-altb'")" = 1 ] &&
    [ "$(sql "SELECT items_new || '/' || items_dup FROM tt.source_runs WHERE source_id='fx-altb' AND status='ok' ORDER BY id DESC LIMIT 1")" = '0/1' ]
}
leak_alt_url() { [ "$(sql "SELECT count(*) FROM tt.items WHERE title LIKE 'Alt story%'")" = 2 ]; }
chk_long() { last="fx-long items: $(n_items fx-long)"; [ "$(n_items fx-long)" = 2 ]; }
leak_long() { [ "$(n_items fx-long)" = 1 ]; }
chk_query() {
  last=$(sql "SELECT string_agg(canonical_url, ' ' ORDER BY canonical_url) FROM tt.items WHERE source_id='fx-query'")
  [ "$last" = 'https://q.test/page?feedname=a&rss=1 https://q.test/page?feedname=a&rss=2 https://q.test/page?feedtype=atom' ]
}
leak_query() { [ "$(n_items fx-query)" = 1 ]; }
# Query components Go's parser drops (a ";", a malformed % escape) are kept:
# two semicolon links and two malformed-escape links are four items, and two
# links that differ only in tracking parameters are one.
chk_query2() {
  last=$(sql "SELECT string_agg(canonical_url, ' ' ORDER BY canonical_url) FROM tt.items WHERE source_id='fx-query2'")
  [ "$(n_items fx-query2)" = 5 ] &&
    [ "$(sql "SELECT count(*) FROM tt.items WHERE canonical_url IN ('https://q2.test/item?id=alpha;one', 'https://q2.test/item?id=beta;two', 'https://q2.test/bad?id=a%zz', 'https://q2.test/bad?id=b%zz', 'https://q2.test/t?id=7')")" = 5 ]
}
# Keys that decode to the same name (x and %78, x+ and x%20) are sorted together
# but keep their written order, so ?x=a&%78=b and ?%78=b&x=a stay different
# links (a server that takes the first x serves a different page for each).
chk_query3() {
  last=$(sql "SELECT string_agg(canonical_url, ' ' ORDER BY canonical_url) FROM tt.items WHERE source_id='fx-query3'")
  [ "$(n_items fx-query3)" = 4 ] &&
    [ "$(sql "SELECT count(*) FROM tt.items WHERE canonical_url IN ('https://q3.test/p?x=a&%78=b', 'https://q3.test/p?%78=b&x=a', 'https://q3.test/p?x+=a&x%20=b', 'https://q3.test/p?x%20=b&x+=a')")" = 4 ]
}
leak_query3() { last="fx-query3 items: $(n_items fx-query3)"; [ "$(n_items fx-query3)" = 2 ]; }
# An item link's host is converted the way the fetch client does it (IDNA before
# case folding): a dotted capital I host and i.test are two hosts, two items,
# and the stored link has the wire form.
chk_hostcase() {
  last=$(sql "SELECT string_agg(canonical_url, ' ' ORDER BY canonical_url) FROM tt.items WHERE source_id='fx-hostcase'")
  [ "$last" = 'http://i.test/item http://xn--i-9bb.test/item' ]
}
leak_hostcase() { last="fx-hostcase items: $(n_items fx-hostcase)"; [ "$(n_items fx-hostcase)" = 1 ]; }
leak_query2() { last="fx-query2 items: $(n_items fx-query2)"; [ "$(n_items fx-query2)" = 3 ]; }

# ── Scenario: the per-host cap on real destinations ───────────────────────
# Six sources on two other hosts redirect to cap.test, and seven name cap.test
# directly: thirteen requests that all end up on one host:port, spelled
# cap.test, cap.test:80, CAP.test:80, cap.test. (trailing dot), CAP.TEST.,
# cap.test:080 and cap.test.:080. No more than 2 may be open there at once, and
# when the last request is done no per-host bucket may remain.

log_ints() { docker logs "$worker_id" 2>&1 | sed -nE "s/.*$1.*[\" ]n\"?[=:] ?\"?([0-9]+).*/\1/p"; } # PATTERN: the n= of each matching worker log line

hosts_items_done() { [ "$(sql "SELECT count(*) FROM tt.items WHERE source_id LIKE 'fx-rc%' OR source_id LIKE 'fx-pa%'")" = 13 ]; }
buckets_idle() { [ "$(log_ints "e2e host buckets" | tail -n 1)" = 0 ]; }
scn_hosts() {
  reset_state
  local i
  # Every request to cap.test waits at a barrier of three (12 s at most): only
  # a client that lets three spellings of the host through at once opens it.
  fx_barrier cap.test 3 12000
  for i in 1 2 3; do fx_mode r1.test "/r/$i.xml" 302 0 0 "http://cap.test:080/cap/$i.xml"; done
  for i in 4 5 6; do fx_mode r2.test "/r/$i.xml" 302 0 0 "http://CAP.TEST./cap/$i.xml"; done
  {
    for i in 1 2 3; do src "fx-rc$i" feed "http://r1.test/r/$i.xml"; done
    for i in 4 5 6; do src "fx-rc$i" feed "http://r2.test/r/$i.xml"; done
    src fx-pa7 feed http://cap.test/cap/7.xml
    src fx-pa8 feed http://cap.test:80/cap/8.xml
    src fx-pa9 feed http://cap.test./cap/9.xml
    src fx-pa10 feed http://CAP.test:80/cap/10.xml
    src fx-pa11 feed http://CAP.TEST./cap/11.xml
    src fx-pa12 feed http://cap.test:080/cap/12.xml
    src fx-pa13 feed http://cap.test.:080/cap/13.xml
  } | set_sources
  fx_barrier_wait cap.test 40 >"$scratch/cap2.barrier"
  poll 60 hosts_items_done || true
  fx_maxconc cap.test >"$scratch/cap2.txt"
  hosts_items=$(sql "SELECT count(*) FROM tt.items WHERE source_id LIKE 'fx-rc%' OR source_id LIKE 'fx-pa%'")
  set_sources_none
  sleep 3
  poll 30 buckets_idle || true
  hosts_buckets_max=$(log_ints 'e2e host buckets' | sort -n | tail -n 1)
  hosts_buckets_last=$(log_ints 'e2e host buckets' | tail -n 1)
}
chk_hosts() {
  last="barrier of 3: $(cat "$scratch/cap2.barrier"); most requests open at once on cap.test: $(cat "$scratch/cap2.txt"); items fetched via redirects and spellings: $hosts_items of 13"
  [ "$(cat "$scratch/cap2.barrier")" = 'timedout 2' ] && [ "$(cat "$scratch/cap2.txt")" = 2 ] && [ "$hosts_items" = 13 ]
}
leak_hosts() {
  last="barrier of 3: $(cat "$scratch/cap2.barrier"); most requests open at once on cap.test: $(cat "$scratch/cap2.txt")"
  case $(cat "$scratch/cap2.barrier") in released\ [3-9]*|released\ 1[0-9]) ;; *) return 1 ;; esac
  [ "$(cat "$scratch/cap2.txt")" -gt 2 ] 2>/dev/null
}
chk_buckets() { last="per-host buckets: most at once ${hosts_buckets_max:-none}, left when idle ${hosts_buckets_last:-none}"; [ "${hosts_buckets_max:-0}" -ge 1 ] && [ "${hosts_buckets_last:-x}" = 0 ]; }
leak_buckets() { [ "${hosts_buckets_last:-0}" -ge 1 ]; }

# ── Scenario: a flood of "Poll now" rows ──────────────────────────────────
# A compromised web process inserts 10,000 distinct ids (inside one transaction,
# so the worker cannot drain between rows). The table holds at most 1000; the
# worker takes at most 100 a tick, drops what names no source, and the one real
# source keeps being scheduled on time, also while that transaction is open: it
# is held until the worker's drain is seen waiting for its lock (the
# pending-count row), and then for another 8 s.

flood_warm() { [ "$(n_runs fx-flood)" -ge 3 ]; }
flood_drained() { [ "$(sql "SELECT count(*) FROM tt.poll_requests")" = 0 ]; }
is_num() { [[ ${1-} =~ ^[0-9]+(\.[0-9]+)?$ ]]; }
# flood_runs_in FROM [TO]: runs of the real source started between two epoch times.
flood_runs_in() { sql "SELECT count(*) FROM tt.source_runs WHERE source_id='fx-flood' AND started_at > to_timestamp($1)${2:+ AND started_at <= to_timestamp($2)}"; }
flood_recovered() { local n; n=$(flood_runs_in "$flood_released") && is_num "$n" && [ "$n" -ge 2 ]; }
scn_flood() { # [nohold: the counter is off, so there is no lock to wait for]
  flood_ok=0 flood_accepted='' flood_drain=0 flood_bogus_jobs='' flood_batch_max=''
  flood_base='' flood_gap='' flood_runs='' flood_lockwait=0 flood_held='' flood_released='' flood_held_runs='' flood_after_runs=''
  reset_state
  fx_mode flood.test /flood.xml 0 0 0
  src fx-flood feed http://flood.test/flood.xml | set_sources
  poll 30 flood_warm || return 0
  local start out hold=true
  [ "${1-}" = nohold ] && hold=false
  sleep 3
  start=$(sql "SELECT clock_timestamp()") || return 0
  flood_base=$(sql "SELECT COALESCE(round(max(extract(epoch FROM gap))::numeric, 2)::text, 'none') FROM (SELECT started_at - lag(started_at) OVER (ORDER BY started_at) AS gap FROM tt.source_runs WHERE source_id='fx-flood' AND started_at < '$start'::timestamptz) g") || return 0
  # One transaction (one -c). The wait runs as postgres, which sees the worker's
  # statement; the rows and the lock stay until the transaction ends.
  out=$(sql "SET ROLE tt_web;
DO \$\$ DECLARE ok int := 0; BEGIN FOR i IN 1..10000 LOOP BEGIN INSERT INTO tt.poll_requests (source_id) VALUES ('bogus-' || i); ok := ok + 1; EXCEPTION WHEN check_violation THEN NULL; END; END LOOP; RAISE NOTICE 'accepted=%', ok; END \$\$;
RESET ROLE;
DO \$\$ DECLARE deadline timestamptz := clock_timestamp() + interval '30 seconds'; BEGIN
  IF NOT $hold THEN RETURN; END IF;
  LOOP
    PERFORM pg_stat_clear_snapshot();
    EXIT WHEN EXISTS (SELECT 1 FROM pg_stat_activity a WHERE a.query LIKE '%DELETE FROM tt.poll_requests%' AND a.pid <> pg_backend_pid() AND pg_backend_pid() = ANY(pg_blocking_pids(a.pid)));
    IF clock_timestamp() > deadline THEN RAISE EXCEPTION 'the drain never waited for the insert'; END IF;
    PERFORM pg_sleep(0.05);
  END LOOP;
  RAISE NOTICE 'held=%', extract(epoch FROM clock_timestamp());
  PERFORM pg_sleep(8);
  RAISE NOTICE 'released=%', extract(epoch FROM clock_timestamp());
END \$\$") || { redact <<<"$out" | tail -n 5; return 0; }
  flood_accepted=$(sed -n 's/.*accepted=\([0-9]*\).*/\1/p' <<<"$out")
  poll 60 flood_drained && flood_drain=1
  if [ "$hold" = true ]; then
    flood_held=$(sed -n 's/.*held=\([0-9.]*\).*/\1/p' <<<"$out")
    flood_released=$(sed -n 's/.*released=\([0-9.]*\).*/\1/p' <<<"$out")
    is_num "$flood_held" && is_num "$flood_released" || return 0
    flood_lockwait=1
    # Scheduling must be seen again after the commit before anything is measured.
    poll 30 flood_recovered || return 0
    flood_held_runs=$(flood_runs_in "$flood_held" "$flood_released") || return 0
    flood_after_runs=$(flood_runs_in "$flood_released") || return 0
  else
    sleep 4
  fi
  flood_bogus_jobs=$(sql "SELECT count(*) FROM tt.river_job WHERE args->>'source_id' LIKE 'bogus-%'") || return 0
  flood_gap=$(sql "SELECT COALESCE(round(max(extract(epoch FROM gap))::numeric, 2)::text, 'none') FROM (SELECT started_at - lag(started_at) OVER (ORDER BY started_at) AS gap FROM tt.source_runs WHERE source_id='fx-flood' AND started_at >= (SELECT max(started_at) FROM tt.source_runs WHERE source_id='fx-flood' AND started_at < '$start'::timestamptz)) g") || return 0
  flood_runs=$(sql "SELECT count(*) FROM tt.source_runs WHERE source_id='fx-flood' AND started_at >= '$start'::timestamptz") || return 0
  flood_batch_max=$(log_ints 'e2e poll batch' | sort -n | tail -n 1)
  flood_ok=1
  set_sources_none
  sleep 2
}
# The schedule numbers are all there and are numbers: the drain was seen
# waiting, and runs were seen again after the commit.
flood_measured() {
  [ "$flood_ok" = 1 ] && [ "$flood_lockwait" = 1 ] && is_num "$flood_gap" && is_num "$flood_base" && is_num "$flood_runs" &&
    is_num "$flood_held_runs" && is_num "$flood_after_runs" && [ "$flood_after_runs" -ge 2 ]
}
chk_flood() {
  last="inserted $flood_accepted of 10000 (table cap 1000); drained=$flood_drain; River jobs for bogus ids: $flood_bogus_jobs; largest batch taken: ${flood_batch_max:-none}; longest gap between runs of the real source: ${flood_gap}s over $flood_runs runs (${flood_base}s before the flood); drain seen waiting: $flood_lockwait; runs while held 8 s: ${flood_held_runs:-none}, after the commit: ${flood_after_runs:-none}"
  [ "$flood_ok" = 1 ] && [ "$flood_accepted" -ge 1 ] && [ "$flood_accepted" -le 1000 ] && [ "$flood_drain" = 1 ] && [ "$flood_bogus_jobs" = 0 ] &&
    [ "${flood_batch_max:-0}" -ge 1 ] && [ "${flood_batch_max:-0}" -le 100 ] && flood_measured && [ "$flood_held_runs" -ge 2 ] && awk -v g="$flood_gap" -v b="$flood_base" -v n="$flood_runs" 'BEGIN{exit !(g <= b + 1.5 && n >= 3)}'
}
leak_flood_cap() { [ "${flood_accepted:-0}" -gt 1000 ]; }
leak_flood_batch() { [ "${flood_batch_max:-0}" -gt 100 ]; }
# At most one run, already queued, starts while the drain waits in the loop.
leak_flood_gap() {
  last="longest gap ${flood_gap:-none}s (${flood_base:-none}s before the flood); drain seen waiting: $flood_lockwait; runs while held: ${flood_held_runs:-none}, after: ${flood_after_runs:-none}"
  flood_measured && [ "$flood_held_runs" -le 1 ] && awk -v g="$flood_gap" -v b="$flood_base" 'BEGIN{exit !(g > b + 1.5)}'
}

# ── Scenario: the cap under every isolation level ─────────────────────────
# Ten concurrent sessions try 150 distinct inserts each (1500 against a cap of
# 1000) as tt_web. Every session takes its snapshot first and waits for a common
# time, so at REPEATABLE READ and SERIALIZABLE the snapshots are all stale when
# the inserts start. The worker is paused (this run's own container) so nothing
# is drained meanwhile. The rows must never exceed 1000 and the counter must equal
# the rows; at READ COMMITTED exactly 1000 are accepted.

cap_session() { # SESSION MODE BARRIER-TIMESTAMP
  local r
  if [ "$2" = 'read committed' ]; then
    printf 'SET ROLE tt_web;\n'
    printf "SELECT pg_sleep(greatest(0, extract(epoch FROM (timestamptz '%s' - clock_timestamp()))));\n" "$3"
    for r in $(seq 1 150); do printf "INSERT INTO tt.poll_requests (source_id) VALUES ('cap-%s-%s');\n" "$1" "$r"; done
  else
    printf 'BEGIN ISOLATION LEVEL %s;\nSELECT 1;\nSET LOCAL ROLE tt_web;\n' "$2"
    printf "SELECT pg_sleep(greatest(0, extract(epoch FROM (timestamptz '%s' - clock_timestamp()))));\n" "$3"
    for r in $(seq 1 150); do printf "INSERT INTO tt.poll_requests (source_id) VALUES ('cap-%s-%s');\n" "$1" "$r"; done
    printf 'COMMIT;\n'
  fi
}
# cap_run MODE: the result lands in cap_rows and cap_counter.
cap_run() {
  local i barrier pids=()
  sql 'DELETE FROM tt.poll_requests' >/dev/null # not TRUNCATE: the paused worker may hold a lock
  barrier=$(sql "SELECT clock_timestamp() + interval '10 seconds'")
  for i in $(seq 1 10); do
    cap_session "$i" "$1" "$barrier" | docker exec -i --user postgres "$postgres_id" psql -X -q -A -t -w -U postgres -d threattracker -f - >/dev/null 2>&1 &
    pids+=("$!")
  done
  wait "${pids[@]}"
  cap_rows=$(sql "SELECT count(*) FROM tt.poll_requests")
  cap_counter=$(sql "SELECT n FROM tt.poll_requests_pending")
}
scn_capacity() {
  reset_state
  docker pause "$worker_id" >/dev/null
  cap_rc=0 cap_rr=0 cap_ser=0
  cap_run 'read committed'; cap_rc="$cap_rows/$cap_counter"
  cap_run 'repeatable read'; cap_rr="$cap_rows/$cap_counter"
  cap_run 'serializable'; cap_ser="$cap_rows/$cap_counter"
  sql 'DELETE FROM tt.poll_requests' >/dev/null
  docker unpause "$worker_id" >/dev/null
}
chk_capacity() {
  last="rows/counter after 1500 concurrent inserts: read committed $cap_rc, repeatable read $cap_rr, serializable $cap_ser"
  local m rows ctr
  [ "$cap_rc" = 1000/1000 ] || return 1
  for m in "$cap_rr" "$cap_ser"; do
    rows=${m%/*} ctr=${m#*/}
    [ "$rows" -ge 1 ] && [ "$rows" -le 1000 ] && [ "$rows" = "$ctr" ] || return 1
  done
}
# The round-3 trigger counted rows through the caller's snapshot.
scn_capacity_old() {
  reset_state
  # shellcheck disable=SC2016 # the dollar quotes are SQL's, not the shell's
  sql 'ALTER TABLE tt.poll_requests DISABLE TRIGGER poll_requests_cap;
CREATE FUNCTION tt.e2e_old_cap() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tt AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(7311001);
  IF (SELECT count(*) FROM tt.poll_requests) >= 1000 THEN RAISE EXCEPTION $m$too many$m$ USING ERRCODE = $m$check_violation$m$; END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER e2e_old_cap BEFORE INSERT ON tt.poll_requests FOR EACH ROW EXECUTE FUNCTION tt.e2e_old_cap()' >/dev/null
  docker pause "$worker_id" >/dev/null
  cap_run 'repeatable read'; cap_rr_old=$cap_rows
  sql 'DELETE FROM tt.poll_requests' >/dev/null
  docker unpause "$worker_id" >/dev/null
  sql 'DROP TRIGGER e2e_old_cap ON tt.poll_requests; DROP FUNCTION tt.e2e_old_cap(); ALTER TABLE tt.poll_requests ENABLE TRIGGER poll_requests_cap' >/dev/null
}
leak_capacity() { last="rows after 1500 concurrent REPEATABLE READ inserts with a snapshot count: $cap_rr_old"; [ "${cap_rr_old:-0}" -gt 1000 ]; }

# ── Scenario: very long Retry-After ───────────────────────────────────────

scn_retry_long() {
  reset_state
  fx_mode flaky.test /flaky/ra-over.xml 429 0 0 '' 99999999999999999999
  fx_mode flaky.test /flaky/ra-year.xml 429 0 0 '' 31536001
  fx_mode flaky.test /flaky/ra-date.xml 429 0 0 '' 'Fri, 01 Jan 2999 00:00:00 GMT'
  {
    src fx-raover feed http://flaky.test/flaky/ra-over.xml
    src fx-rayear feed http://flaky.test/flaky/ra-year.xml
    src fx-radate feed http://flaky.test/flaky/ra-date.xml
  } | set_sources
  poll 30 ra_long_done || true
  sleep 1
  sql "SELECT source_id || ' ' || round(extract(epoch FROM next_run_at - finished_at))::bigint FROM tt.source_runs WHERE source_id LIKE 'fx-ra%' AND status='rate_limited' ORDER BY source_id, id" >"$scratch/ra-long.txt"
  set_sources_none
}
ra_long_done() { [ "$(sql "SELECT count(DISTINCT source_id) FROM tt.source_runs WHERE source_id LIKE 'fx-ra%' AND status='rate_limited'")" = 3 ]; }
chk_retry_long() {
  last=$(tr '\n' ';' <"$scratch/ra-long.txt")
  [ "$(wc -l <"$scratch/ra-long.txt" | tr -d ' ')" = 3 ] && awk '{if ($2 < 86390 || $2 > 86410) bad=1} END{exit bad}' "$scratch/ra-long.txt"
}
leak_retry_long() { [ "$(wc -l <"$scratch/ra-long.txt" | tr -d ' ')" -ge 1 ] && awk '$2 < 3600 {found=1} END{exit !found}' "$scratch/ra-long.txt"; }

# ── Least privilege: what the web role may do with the job queue ──────────

tt_web_denied() { local out; out=$(sql "SET ROLE tt_web; $1"); case $out in *'permission denied'*) return 0 ;; esac; last="not refused: $out"; return 1; }
chk_least_priv() {
  local t c rc
  t=$(sql "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace CROSS JOIN LATERAL aclexplode(c.relacl) a JOIN pg_roles r ON r.oid = a.grantee WHERE n.nspname = 'tt' AND c.relname LIKE 'river%' AND r.rolname = 'tt_web'")
  c=$(sql "SELECT count(*) FROM pg_attribute at JOIN pg_class c ON c.oid = at.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace CROSS JOIN LATERAL aclexplode(at.attacl) a JOIN pg_roles r ON r.oid = a.grantee WHERE n.nspname = 'tt' AND c.relname LIKE 'river%' AND r.rolname = 'tt_web'")
  last="tt_web privileges on river_* tables and sequences: $t, on their columns: $c"
  [ "$t" = 0 ] && [ "$c" = 0 ] || return 1
  tt_web_denied "INSERT INTO tt.river_job (kind, args, state, max_attempts, priority, queue) VALUES ('poll_source', '{}', 'available', 1, 1, 'default')" &&
    tt_web_denied "UPDATE tt.river_job SET kind = kind WHERE false" &&
    tt_web_denied "UPDATE tt.river_job SET kind = 'x'" &&
    tt_web_denied "SELECT count(*) FROM tt.river_job" &&
    tt_web_denied "SELECT * FROM tt.poll_requests" &&
    tt_web_denied "DELETE FROM tt.poll_requests" &&
    [ "$(sql "SET ROLE tt_web; INSERT INTO tt.poll_requests (source_id) VALUES ('e2e-probe') ON CONFLICT DO NOTHING" | grep -c ERROR)" = 0 ]
  rc=$?
  # (The worker may already have taken the row: it drains the table every tick.)
  sql "DELETE FROM tt.poll_requests WHERE source_id='e2e-probe'" >/dev/null
  return $rc
}
# The same check must catch a grant like round 1's UPDATE (kind).
leak_least_priv() {
  local rc=1
  sql "GRANT UPDATE (kind) ON tt.river_job TO tt_web" >/dev/null
  chk_least_priv || rc=0
  sql "REVOKE UPDATE (kind) ON tt.river_job FROM tt_web" >/dev/null
  return $rc
}

# ── Scenario: server-sent events ──────────────────────────────────────────

sse_code() { # COOKIE?: the status of GET /api/events (the stream is cut after 3 s)
  if [ "${1-}" = anon ]; then
    curl -sk --noproxy '*' --max-time 3 -o /dev/null -w '%{http_code}' "$base_url/api/events"
  else
    curl -sk --noproxy '*' --max-time 3 -o /dev/null -w '%{http_code}' -H "Cookie: __Host-tt_session=$session" "$base_url/api/events"
  fi
}
scn_sse() {
  reset_state
  src fx-sse feed http://feeds.test/atom.xml 7d | set_sources
  poll 30 items_are fx-sse 2 || true
  sse_anon_code=$(sse_code anon)
  sse_auth_code=$(sse_code)
  : >"$scratch/sse.out"
  curl -sk -N --noproxy '*' --max-time 40 -H "Cookie: __Host-tt_session=$session" "$base_url/api/events" >"$scratch/sse.out" 2>/dev/null &
  sse_pid=$!
  bg_pids+=("$sse_pid")
  poll 15 grep -q 'event: hello' "$scratch/sse.out" || true
  # A poll with nothing new: a "source" change. A new source: an "items" change.
  api POST /api/sources/fx-sse/poll '{}'
  poll 15 grep -q '"kind":"source","source_id":"fx-sse"' "$scratch/sse.out" || true
  {
    src fx-sse feed http://feeds.test/atom.xml 7d
    src fx-sse2 feed http://feeds.test/feed.json 7d
  } | set_sources
  poll 20 grep -q '"kind":"items","source_id":"fx-sse2"' "$scratch/sse.out" || true
  kill "$sse_pid" >/dev/null 2>&1
  # A client that reads one byte a second must not stop another from being served.
  : >"$scratch/sse-fast.out"
  curl -sk -N --noproxy '*' --limit-rate 1 --max-time 40 -H "Cookie: __Host-tt_session=$session" "$base_url/api/events" >/dev/null 2>&1 &
  sse_slow_pid=$!
  curl -sk -N --noproxy '*' --max-time 40 -H "Cookie: __Host-tt_session=$session" "$base_url/api/events" >"$scratch/sse-fast.out" 2>/dev/null &
  sse_fast_pid=$!
  bg_pids+=("$sse_slow_pid" "$sse_fast_pid")
  poll 15 grep -q 'event: hello' "$scratch/sse-fast.out" || true
  for _ in 1 2 3 4 5 6; do api POST /api/sources/fx-sse/poll '{}'; sleep 0.7; done
  sleep 1
  sse_fast_changes=$(grep -c 'event: change' "$scratch/sse-fast.out")
  kill -0 "$sse_slow_pid" 2>/dev/null && sse_slow_alive=1 || sse_slow_alive=0
  kill "$sse_slow_pid" "$sse_fast_pid" >/dev/null 2>&1
  wait "$sse_slow_pid" "$sse_fast_pid" 2>/dev/null
  # The connection limit: 105 clients ask, 100 streams open and the rest (and the
  # probe below) are refused until one closes.
  sse_pids=()
  rm -f "$scratch"/sse-c*.code
  for i in $(seq 1 105); do
    curl -sk -N --noproxy '*' --max-time 14 -o /dev/null -w '%{http_code} connect=%{time_appconnect} first=%{time_starttransfer} exit=%{exitcode}' -H "Cookie: __Host-tt_session=$session" "$base_url/api/events" >"$scratch/sse-c$i.code" 2>/dev/null &
    sse_pids+=("$!")
  done
  bg_pids+=("${sse_pids[@]}")
  sleep 7
  sse_over_code=0
  for _ in 1 2 3; do
    sse_over_code=$(sse_code)
    [ "$sse_over_code" = 503 ] && break
    sleep 0.5
  done
  wait "${sse_pids[@]}" 2>/dev/null
  # The status each of the 105 clients got (streams are cut at 14 s, status 200).
  sse_codes=$(cut -d' ' -f1 "$scratch"/sse-c*.code 2>/dev/null | sort | uniq -c | sed 's/^ *\([0-9]*\) /\1x HTTP-/' | tr '\n' ' ')
  sse_sample=$(head -qn1 "$scratch/sse-c1.code" "$scratch/sse-c50.code" "$scratch/sse-c105.code" 2>/dev/null | tr '\n' '|')
  sleep 1.5
  sse_after_code=$(sse_code)
}
chk_sse_limits() {
  last="slow client alive=$sse_slow_alive, the other client got $sse_fast_changes change events; with 100 streams open another is $sse_over_code; after they close: $sse_after_code; the 105 clients got: ${sse_codes:-nothing} (e.g. $sse_sample)"
  [ "$sse_slow_alive" = 1 ] && [ "$sse_fast_changes" -ge 6 ] && [ "$sse_over_code" = 503 ] && [ "$sse_after_code" = 200 ]
}
leak_sse_limit() { [ "$sse_over_code" = 200 ]; }
chk_sse() {
  last="anon=$sse_anon_code auth=$sse_auth_code stream: $(head -c 300 "$scratch/sse.out" | tr '\n' '|')"
  [ "$sse_anon_code" = 401 ] && [ "$sse_auth_code" = 200 ] &&
    grep -q 'event: hello' "$scratch/sse.out" && grep -q 'event: change' "$scratch/sse.out" &&
    grep -q '"kind":"source","source_id":"fx-sse"' "$scratch/sse.out" &&
    grep -Eq '"kind":"items","source_id":"fx-sse2","new":2,"ids":\[[0-9]+,[0-9]+\]' "$scratch/sse.out"
}
chk_sse_ids_only() {
  last=$(grep -c . "$scratch/sse.out")
  ! grep -qiE 'Fixture|JSON Feed|<|title|http' "$scratch/sse.out" || { last=$(grep -iE 'Fixture|<|title|http' "$scratch/sse.out" | head -n 2); return 1; }
}
leak_sse_noauth() { [ "$sse_anon_code" = 200 ]; }

# ── Positive run ──────────────────────────────────────────────────────────

# TT_SOURCES_E2E_ONLY=pipeline,timing,api,sse,trust,binding,redact,dedupe,hosts,retry,privilege (any of these) runs just those scenarios (and no
# negative runs): for working on one part. Unset, the whole suite runs.
# TT_SOURCES_E2E_VERBOSE=1 prints what the checks measured (delays, counts).
want() { [ -z "${TT_SOURCES_E2E_ONLY-}" ] || case ",$TT_SOURCES_E2E_ONLY," in *",$1,"*) true ;; *) false ;; esac; }

if want pipeline; then
  echo "scenario: pipeline (file edits, every connector, dedupe, hostile content)"
  scn_pipeline
  check '(a) a feed added by editing the config file produces its items (tracking parameters stripped from the canonical URL)' chk_rss
  check '(a) the first run is recorded: status ok, HTTP 200, 4 new, 0 duplicate' chk_first_run_counts
  check '(a) repeat polls send If-None-Match and get 304: recorded as not_modified, nothing added' chk_304
  check '(a) a syndicated duplicate is stored once: the same story from two sources (content match) and the same URL with tracking parameters (URL match) are recorded in item_sources' chk_syndication
  check '(a) the second source'"'"'s run is recorded as 0 new, 2 duplicate' chk_syndication_run
  check '(b) RSS 0.91, Atom and JSON Feed parse (counts, author, URL, sanitized body)' chk_feed_types
  check '(b) cisa-kev: 3 items, CVE title, catalog URL, date added; repeat poll is a 304' chk_kev
  check '(b) nvd-cve: 2 items, CVSS in the text, the API key sent as apiKey, the next window starts where the last ended' chk_nvd
  check '(b) github-advisories: 2 items, html_url, the token sent as Bearer, API version header, repeat poll is a 304' chk_ghsa
  check '(b) json-api: mapping paths, relative link resolved, unix and ISO dates, the auth header built from the secret reference' chk_json
  check '(e) script, style, event handlers, images, frames and javascript: links are stripped; a safe link is kept' chk_hostile
  check '(e) an absurd past date and an absurd future date are stored as no date' chk_dates
  check '(e) a feed of 1000 entries yields at most 200 items' chk_cap
  check '(e) links inside content are never fetched (no request to the hosts they name)' chk_no_follow
  check '(e) a response that is not a feed, and a JSON file that is not JSON, are recorded as errors with no items' chk_bad_feeds
  check '(f) no secret appears in tt.source_runs, tt.items, the audit log, the config file or any container log, even after a failed authenticated request' chk_no_secret_leak
fi

if want pipeline; then
  echo "scenario: disabling and removing sources"
  scn_disable
  check '(f) a disabled source and a removed source stop polling; their items stay' chk_disable
fi

if want timing; then
  echo "scenario: scheduler timing (intervals run $scale times faster)"
  scn_timing
  check '(c) jitter: every delay is within ±10% of the interval' chk_jitter_bounds
  check '(c) jitter: delays actually vary' chk_jitter_spread
  check '(c) backoff: after the n-th failure the delay is 2^n × interval; jitter is applied first and the result is cut to the cap of 8 × interval, so no delay ever exceeds it' chk_backoff
  check '(c) unhealthy after 10 failures in a row, not before' chk_unhealthy
  check '(c) one success makes the source healthy again (failures back to 0)' chk_recovery
  check '(c) a 429 with Retry-After is recorded as rate_limited and the next run waits for it' chk_retry_after
  check '(c) at most 2 requests are open to one host (and 2 are reached)' chk_host_cap
fi

if want api; then
  echo "scenario: web API"
  scn_api
  check '(a) a source added through the web API is saved to the config file, polled, recorded in config_versions and the audit log' chk_api_add
  check '(a) the API refuses an invalid source (422 with the config path), a plain secret (400) and a duplicate id (409), and changes nothing' chk_api_rejects
  check '(a) a json-api source with a secret reference is added through the API and fetched with its auth header' chk_api_auth_source
  check '(a) update and list: the edit is in the file and in the listing, with runtime state' chk_api_update
  check '(f) disabling through the API stops polling, enabling resumes it' chk_api_toggle
  check '(f) deleting through the API stops polling and keeps the items' chk_api_delete
  check '(c) Poll now queues a run at once for an enabled source (202; web records a request, the worker enqueues it), refuses an unknown (404) or disabled (409) one and an unauthenticated caller (401)' chk_poll_now
  check '(web) a state-changing request without the CSRF header is refused (403) and changes nothing' chk_csrf
fi

if want sse; then
  echo "scenario: server-sent events"
  scn_sse
  check '(d) an authenticated client receives change events (source and items, ids only); an unauthenticated one is refused (401)' chk_sse
  check '(d) event payloads carry no item text' chk_sse_ids_only
  check '(d) a client that reads one byte a second does not stop another being served; the 101st open stream is refused (503) until one closes' chk_sse_limits
fi

if want trust; then
  echo "scenario: credentials and redirects"
  scn_trust
  check '(trust) the NVD key and the GitHub token go to the official origin only: a source with another url (a mirror) is sent neither' chk_trust_keys
  check '(trust) a source'"'"'s auth header reaches its own url and is not sent on when that url redirects to another origin' chk_trust_redirect
  check '(trust) the client sends no credential on a redirect to another scheme, port or host (https to http on the same host included)' chk_redirect_proof
fi

if want binding; then
  echo "scenario: a credential is bound to the origin inside its secret"
  scn_binding
  check '(bind) the normal case: a source whose url is the origin written in its secret sends the credential and gets its items' chk_bind_normal
  check '(bind) changing the url of a login source to another host (same secret reference): that host gets no credential and the run records auth_origin_mismatch' chk_bind_changed
  check '(bind) a new source reusing the same reference with a different url: no credential, auth_origin_mismatch, no items' chk_bind_reuse
  check '(bind) an integration reference (NVD key, GitHub token) used as a source secret is refused: no credential is sent, auth_origin_mismatch' chk_bind_integration
  check '(bind) the failed runs store only the fixed category: no origin, key or credential' chk_bind_nothing_stored
  scn_seal
  check '(bind) pasting a key for a source seals "<origin of its url> <key>": the source works, the file holds neither key nor origin, and moving the url elsewhere sends nothing' chk_seal
  scn_intbound
  check '(bind) a source-bound secret set as integrations.nvd.api_key and integrations.github.token is refused: nvd.test and gh.test get no apiKey or Authorization, one warning per integration, no value or origin in the log' chk_bind_int_key
fi

if want redact; then
  echo "scenario: short secrets and hostile error text"
  scn_redact
  check '(f) a server that repeats a 1-, 2- or 3-byte credential in its error answer: none appears in tt.source_runs, the API or the logs; runs store a fixed category, not server text' chk_redact
fi

if want dedupe; then
  echo "scenario: dedupe"
  scn_dedupe2
  check '(a) a duplicate'"'"'s other URL is remembered: when its text later changes it still matches by URL and no second item appears' chk_alt_url
  check '(a) entries with the same title and the same first 2000+ characters but different endings are two items' chk_long
  check '(a) parameters such as rss, feedname and feedtype stay in the canonical URL (utm_ is dropped): three items' chk_query
  check '(a) links differing only in a ";" value or a malformed % escape stay distinct items; tracking parameters are still stripped (5 items from 6 links)' chk_query2
  check '(a) query keys that decode to the same name (x, %78; x+, x%20) keep their written order: four links, four items, raw bytes kept' chk_query3
  check '(a) an item link whose host is a dotted capital I stays distinct from i.test, and its stored link has the wire form (xn--i-9bb.test)' chk_hostcase
fi

if want hosts; then
  echo "scenario: per-host cap on redirect destinations"
  scn_hosts
  check '(c) thirteen requests that end on one host (by redirect or direct; cap.test, cap.test., CAP.TEST., with :80 or :080) never have more than 2 open there' chk_hosts
  check '(c) when the last request to a destination is done its bucket is gone (no per-host state left when idle)' chk_buckets
fi

if want flood; then
  echo "scenario: a flood of Poll now requests"
  scn_flood
  check '(web) 10,000 bogus Poll now rows: at most 1000 are accepted, all are drained in batches of at most 100, none becomes a job, and the real source keeps its schedule' chk_flood
fi

if want capacity; then
  echo "scenario: the Poll now cap under every isolation level"
  scn_capacity
  check '(web) 1500 concurrent inserts: at READ COMMITTED exactly 1000 are accepted; at REPEATABLE READ and SERIALIZABLE never more than 1000, and the counter equals the rows' chk_capacity
  scn_capacity_old
  expect_leak 'with the round-3 snapshot count(*) trigger, concurrent REPEATABLE READ inserters take 1500 rows' leak_capacity
fi

if want retry; then
  echo "scenario: very long Retry-After"
  scn_retry_long
  check '(c) a Retry-After over a year, beyond 64 bits, or a date in the year 2999 waits 24 hours, not 0' chk_retry_long
fi

if want privilege; then
  echo "scenario: least privilege for Poll now"
  check '(web) tt_web has no privilege on any River table, sequence or column; it may only insert into tt.poll_requests' chk_least_priv
  expect_leak 'with UPDATE (kind) on river_job granted to tt_web again, the check fails' leak_least_priv
  check '(web) tt_web has no privilege on River objects (re-checked after the injected grant is revoked)' chk_least_priv
fi

# ── Negative runs: the same scenarios against deliberately broken builds ──

# holders: disabled sources that name every secret file the suite uses.
holders() {
  local n
  printf '  - id: holder\n    name: holder\n    type: json-api\n    url: http://api.test/v1/alerts\n    enabled: false\n    interval: 1d\n    trust: 1\n'
  printf '    auth: {header: Authorization, value: "Bearer {{secret}}", secret: file:///run/secrets/src_api_token}\n'
  printf '    mapping: {items: "$.data[*]", title: "$.headline", link: "$.url"}\n'
  for n in 1 2 3; do
    printf '  - id: holder%s\n    name: holder%s\n    type: json-api\n    url: http://api.test/v1/alerts\n    enabled: false\n    interval: 1d\n    trust: 1\n' "$n" "$n"
    printf '    auth: {header: Authorization, value: "Bearer {{secret}}", secret: file:///run/secrets/src_short%s}\n' "$n"
    printf '    mapping: {items: "$.data[*]", title: "$.headline", link: "$.url"}\n'
  done
}
# swap_break FAULTS: restart web and worker on the broken image with FAULTS
# (comma-separated) switched on, and unlock them again.
swap_break() {
  # The worker is told its secrets when it is unlocked, from the references the
  # config names at that moment: name them all (disabled holder sources), so the
  # scenario that follows has them whatever the last scenario left.
  holders | set_sources
  export TT_SRC_IMAGE="$project-broken:local" TT_E2E_BREAK="$1"
  if ! { "${compose[@]}" up -d --no-deps --force-recreate worker web && "$repo_root/scripts/unlock.sh"; } >"$scratch/swap.log" 2>&1; then
    fail "start the broken build ($1)"; redact <"$scratch/swap.log" | tail -n 20; return 1
  fi
  worker_id=$(cid worker)
  web_id=$(cid web)
  if ! poll 60 bash -c 'docker logs "$0" 2>&1 | grep -q "source scheduler starting"' "$worker_id"; then
    fail "the broken build ($1) did not start its scheduler within 60 s"; return 1
  fi
  csrf=$(curl -sk --noproxy '*' --max-time 10 -H "Cookie: __Host-tt_session=$session" "$base_url/api/session" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("csrf",""))')
  if [ -z "$csrf" ]; then fail "the broken build ($1) gave no CSRF token for the seeded session"; return 1; fi
}

if [ -z "${TT_SOURCES_E2E_ONLY-}" ]; then
  echo "negative: building the broken image"
  if docker build -q --build-arg GO_TAGS="e2e brokensrc" -t "$project-broken:local" "$repo_root" >"$scratch/nb.log" 2>&1; then pass 'build the deliberately broken image'; else fail 'build the deliberately broken image'; redact <"$scratch/nb.log" | tail -n 20; exit 1; fi

  echo "negative: timing faults (no jitter, no backoff, Retry-After ignored, never unhealthy, no host cap)"
  if swap_break jitter-none,nobackoff,retryafter,unhealthy,hostcap; then
    scn_timing
    expect_leak 'with jitter removed every delay is the same, so the spread check fails' leak_jitter_none
    expect_leak 'with backoff removed the delay stays at the interval, so the backoff check fails' leak_nobackoff
    expect_leak 'with the unhealthy rule removed a source with 10+ failures is not unhealthy' leak_unhealthy
    expect_leak 'with Retry-After ignored the next run comes sooner than the server asked' leak_retry_after
    expect_leak 'with the host cap removed more than 2 requests are open to one host' leak_host_cap
  fi
  echo "negative: timing faults (jitter far too wide, backoff without a cap)"
  if swap_break jitter-wide,nocap; then
    scn_timing
    expect_leak 'with jitter of ±50% the bounds check fails' leak_jitter_wide
    expect_leak 'with the cap removed a late backoff passes 8 × interval' leak_nocap
  fi
  echo "negative: a source that never recovers; the cap applied before jitter"
  if swap_break norecover,jittercap; then
    scn_timing series-only
    expect_leak 'a success does not clear an unhealthy source' leak_norecover
    expect_leak 'with the cap applied before jitter a late backoff delay passes 8 × interval' leak_jittercap
  fi
  echo "negative: integration keys attached to any url, credentials kept on redirects"
  if swap_break bindcreds,redirect-creds; then
    scn_trust
    expect_leak 'with the origin check removed a mirror receives the NVD key and the GitHub token' leak_trust_keys
    expect_leak 'with the redirect check removed the auth header follows a redirect to another origin' leak_trust_redirect
  fi
  echo "negative: the origin written in the secret is ignored"
  if swap_break authorigin; then
    scn_binding
    expect_leak 'with the embedded origin ignored a changed url, a reused reference and an integration reference all receive the credential' leak_bind
  fi
  echo "negative: a source-bound secret accepted as an integration key"
  if swap_break intbound; then
    scn_intbound
    expect_leak 'with the bound-secret refusal removed the official NVD and GitHub hosts receive the source credential' leak_bind_int_key
  fi
  echo "negative: the paste endpoint stores the bare key"
  if swap_break seal-noorigin; then
    scn_seal
    expect_leak 'with the origin left out of the sealed value the pasted key is refused by the worker (no items, auth_origin_mismatch)' leak_seal
  fi
  expect_leak 'with the origin check removed from the client, a credential follows https-to-http, port and host redirects' leak_redirect_proof
  expect_leak 'with case folded before the IDNA conversion, a dotted capital I host shares an origin and a bucket with i.test while the wire names differ' leak_hostorder
  echo "negative: server text and short secrets stored"
  if swap_break shortsecret; then
    scn_redact
    expect_leak 'with the server'"'"'s content type quoted and secrets under 4 bytes left alone, a 1-byte credential reaches tt.source_runs' leak_redact
  fi
  echo "negative: dedupe by first URL only, 2000-character content hash, all parameters stripped"
  if swap_break dedupe-alturl,hash2000,trackall,oldquery; then
    scn_dedupe2
    expect_leak 'without alternate-URL memory a rewritten duplicate becomes a second item' leak_alt_url
    expect_leak 'with a hash of the first 2000 characters two different entries merge' leak_long
    expect_leak 'with rss, feedname and feedtype stripped three different pages merge into one' leak_query
    expect_leak 'with the query read by u.Query() the ";" and malformed-escape links collapse to one item each (3 items from 6 links)' leak_query2
  fi
  echo "negative: query keys sorted by their raw spelling, item hosts lower-cased before IDNA"
  if swap_break rawsort,itemhost; then
    scn_dedupe2
    expect_leak 'with keys sorted by raw spelling, x/%78 and x+/x%20 in either order merge (2 items from 4 links)' leak_query3
    expect_leak 'with the item host lower-cased before IDNA, a dotted capital I host merges with i.test (1 item from 2 links)' leak_hostcase
  fi
  echo "negative: equivalent spellings of one host in separate buckets, buckets never removed"
  if swap_break dest-canon,bucket-leak; then
    scn_hosts
    expect_leak 'with spellings left as written (trailing dot, :080) more than 2 requests are open to one host' leak_hosts
    expect_leak 'with buckets never removed they remain after the last request' leak_buckets
  fi
  echo "negative: no cap on pending Poll now rows, no batch limit"
  if swap_break poll-unbounded; then
    sql "ALTER TABLE tt.poll_requests DISABLE TRIGGER poll_requests_cap" >/dev/null
    scn_flood nohold
    sql "ALTER TABLE tt.poll_requests ENABLE TRIGGER poll_requests_cap" >/dev/null
    expect_leak 'with the table cap disabled all 10,000 rows are accepted' leak_flood_cap
    expect_leak 'with batching removed the worker takes more than 100 rows in one tick' leak_flood_batch
  fi
  echo "negative: Poll now drained inside the scheduling loop"
  if swap_break poll-inline; then
    scn_flood
    expect_leak 'with the drain in the scheduling loop an open flood transaction stops the real source being scheduled' leak_flood_gap
  fi
  echo "negative: the host cap only on the first URL"
  if swap_break gate-first-hop; then
    scn_hosts
    expect_leak 'with the cap applied only to the first URL, redirects push more than 2 requests onto one host' leak_hosts
  fi
  echo "negative: Retry-After over the limit treated as none"
  if swap_break retryafter-zero; then
    scn_retry_long
    expect_leak 'with a huge Retry-After treated as zero the next run comes at once' leak_retry_long
  fi
  echo "negative: URL dedupe off"
  if swap_break dedupe-url; then
    scn_pipeline
    expect_leak 'without URL dedupe the same URL with tracking parameters is stored again (content dedupe alone does not catch it)' leak_dedupe_url
  fi
  echo "negative: content dedupe off"
  if swap_break dedupe-content; then
    scn_pipeline
    expect_leak 'without content dedupe a syndicated reprint under another URL is stored again (URL dedupe alone does not catch it)' leak_dedupe_content
  fi
  echo "negative: no sanitizer, no date check, no conditional GET, secret in errors, disabled sources polled"
  if swap_break sanitize,date,conditional,leak,disabled; then
    scn_pipeline
    expect_leak 'without the sanitizer a script tag is stored' leak_sanitize
    expect_leak 'without the date check absurd dates are stored' leak_dates
    expect_leak 'without conditional requests no 304 is ever seen' leak_no304
    expect_leak 'without redaction the secret reaches tt.source_runs' leak_secret
    scn_disable
    expect_leak 'with the enabled check removed a disabled source is still polled' leak_disable
  fi
  echo "negative: tracking parameters kept in the canonical URL, no item cap"
  if swap_break canon,maxitems; then
    scn_pipeline
    expect_leak 'without stripping, the canonical URL keeps utm_source' leak_canon
    expect_leak 'without the item cap a 1000-entry feed gives more than 200 items' leak_cap
  fi
  echo "negative: web faults (no CSRF check on source endpoints, no authentication on the event stream, no stream limit)"
  if swap_break csrf,sse-noauth,sse-nolimit; then
    scn_api
    expect_leak 'without the CSRF check a request with no CSRF header changes the config' leak_csrf
    scn_sse
    expect_leak 'without authentication an anonymous client gets the event stream' leak_sse_noauth
    expect_leak 'without the stream limit the 101st open stream is accepted' leak_sse_limit
  fi
fi

# A negative proof that was skipped (its broken build did not start) is not a
# pass: a full run must execute exactly the number of proofs it was written with.
if [ -z "${TT_SOURCES_E2E_ONLY-}" ]; then
  printf 'negative proofs executed: %s (expected %s)\n' "$neg_ran" "$neg_expected"
  if [ "$neg_ran" -eq "$neg_expected" ]; then pass "every negative proof ran ($neg_ran of $neg_expected)"; else fail "negative proofs executed: $neg_ran, expected $neg_expected"; fi
fi

[ "$failed" -eq 0 ]
