#!/usr/bin/env bash
# End-to-end proof for the enrichment card (design §6.1, §12.1): CVSS, severity,
# CWE, vendors and products from the NVD per CVE, EPSS from FIRST and the KEV
# flag from the CISA catalog reach tt.cves, and the lookups behave: off by
# default (zero requests), the NVD key only to the official NVD host, the NVD
# request rate (5 per 30 s without a key, 50 with one), Retry-After and 403
# back-off, the daily cap, the TTL, caching of "not found", KEV additions and
# removals, EPSS batches, and hostile answers (garbage, oversized, out of range)
# that store nothing and keep the old values. Status in tt.integration_state is
# a fixed category, never the server's words.
#
# Brings up the real Compose stack under a unique project name, with a fixture
# standing in for "the public internet" (the NVD, EPSS and KEV APIs and a
# wildcard DNS server on a public-range address, reached only through the egress
# proxy), so it needs no internet. It publishes only the web port and the
# fixture's control port on random free loopback ports, and it only ever touches
# containers, networks, volumes and images of its own project (cleanup also runs
# on abort).
#
# Time is compressed: the worker is built with the e2e tag, runs every interval,
# the TTL and the "day" 1440 times faster (a day is 60 s) and the NVD's 30-second
# rate window 10 times faster (3 s).
#
# Every key check has a negative twin that must FAIL against a deliberately
# broken build (tags e2e and brokensrc; the fault is chosen at run time with
# TT_E2E_BREAK, one image, several faults). No secret value is printed: logs
# shown on a failure go through redact(). Needs bash, Docker with Compose, Go,
# Python 3, curl and openssl.

set -o pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-enrich-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-enrich-e2e.XXXXXX") || exit 1
export BUILDX_CONFIG="$scratch/buildx"
passed=0
failed=0
neg_ran=0 # negative proofs executed (expect_leak calls); a full run must end with neg_expected
neg_expected=20 # the number of expect_leak calls in this file; update it when a proof is added or removed
stack_up=0
last=
images=("$project:local" "$project-postgres:local" "$project-smokescreen:local" "$project-broken:local")
scale=1440 # intervals, the TTL and the day run this many times faster
rate_scale=10 # the NVD's 30 s window is 3 s
window_ms=3000

# ENRICH_E2E_ONLY=a,b limits a run to those groups (development aid; a full run, the
# only one that counts, leaves it unset): disabled values key pace throttle epss kev
# reload acct cap, and for the broken builds n-disable n-pace n-cap n-ttl n-validate n-batch
# n-kevkeep n-kevempty n-kevfloor n-kevclear n-kevdate n-acct n-epsslate.
only=${ENRICH_E2E_ONLY:-}
want() { [ -z "$only" ] && return 0; case ",$only," in *",$1,"*) return 0 ;; esac; return 1; }

pass() { passed=$((passed + 1)); printf 'PASS %s\n' "$1"; }
fail() {
  failed=$((failed + 1))
  printf 'FAIL %s\n' "$1"
  if [ -n "$last" ]; then printf '     got: %s\n' "$(printf '%s' "$last" | redact | head -c 600)"; fi
}
# check LABEL CMD...: CMD may leave a note in $last, which is shown on failure.
check() {
  label=$1
  shift
  last=
  if "$@"; then pass "$label"; else fail "$label"; fi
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
# no-op when that image was never built.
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
  give_back_scratch
  docker network rm "$project-probe" >/dev/null 2>&1 || true
  docker image rm "${images[@]}" >/dev/null 2>&1 || true
  left=$(docker ps -a -q --filter "label=com.docker.compose.project=$project" 2>/dev/null | wc -l | tr -d ' ')
  left_nets=$(docker network ls -q --filter "label=com.docker.compose.project=$project" 2>/dev/null | wc -l | tr -d ' ')
  left_vols=$(docker volume ls -q --filter "label=com.docker.compose.project=$project" 2>/dev/null | wc -l | tr -d ' ')
  left_imgs=$(docker image ls -q "$project*" 2>/dev/null | wc -l | tr -d ' ')
  left_probe=$(docker network ls -q --filter "name=^$project-probe\$" 2>/dev/null | wc -l | tr -d ' ')
  left_helper=$(docker ps -a -q --filter "name=^$project-chown\$" 2>/dev/null | wc -l | tr -d ' ')
  if [ "$left$left_nets$left_vols$left_imgs$left_probe$left_helper" = 000000 ]; then pass 'no containers, networks, volumes or images of this run remain'; else fail "leftovers: containers=$left networks=$left_nets volumes=$left_vols images=$left_imgs probe-network=$left_probe helper=$left_helper"; fi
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
nvd_key=$(openssl rand -hex 16)

cat >"$scratch/compose.enrich.yaml" <<YAML
services:
  web:
    image: \${TT_SRC_IMAGE:-$project:local}
    build:
      args:
        GO_TAGS: e2e
  worker:
    image: \${TT_SRC_IMAGE:-$project:local}
    build:
      args:
        GO_TAGS: e2e
    environment:
      TT_E2E_TIME_SCALE: "$scale"
      TT_E2E_RATE_SCALE: "$rate_scale"
      TT_E2E_BREAK: "\${TT_E2E_BREAK:-}"
      # The fixture standing in for the official NVD host (the real one is https
      # and out of reach). nvd2.test is another host: it gets no key.
      TT_E2E_OFFICIAL_NVD: http://nvd.test
      TT_E2E_ENRICH_NVD_URL: "\${TT_NVD_URL:-http://nvd.test/rest/json/cves/2.0}"
      TT_E2E_ENRICH_EPSS_URL: http://epss.test/data/v1/epss
      TT_E2E_ENRICH_KEV_URL: http://kev.test/feeds/kev.json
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
    command: ["enrich-fixture", "$pub_ip"]
    environment:
      FIXTURE_NVD_KEY: "$nvd_key"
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
export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="$repo_root/compose.yaml:$scratch/compose.enrich.yaml"
compose=(docker compose -p "$project" --project-directory "$repo_root" -f "$repo_root/compose.yaml" -f "$scratch/compose.enrich.yaml")
printf 'server:\n  bind_addr: 127.0.0.1\n  port: %s\n' "$TT_PORT" >"$TT_CONFIG"
chmod 0777 "$scratch/config"
chmod 0755 "$scratch/certs"

if (umask 077 && env TT_SECRETS_PROVIDER=file "$repo_root/scripts/init.sh" >"$scratch/init.log" 2>&1); then pass 'generate isolated startup secrets'; else fail 'generate isolated startup secrets'; redact <"$scratch/init.log" | tail -n 20; exit 1; fi
chmod -R a+rwX "$scratch/config"
# The NVD key travels as a file:// reference (the worker loads it at unlock). It
# is a test value made for this run.
printf '%s' "$nvd_key" >"$scratch/secrets/enrich_nvd_key"
chmod 0600 "$scratch/secrets/enrich_nvd_key"
cp "$TT_CONFIG" "$scratch/init.yaml"
if grep -Eq '^(sources|extraction|enrichment|integrations):' "$scratch/init.yaml"; then fail 'the base config must not set sources, extraction, enrichment or integrations (the suite appends them)'; exit 1; fi

# The settings apply_config writes: the enrichment section, and whether the
# integrations.nvd key is switched on.
E_SECTION=1 E_NVD=false E_CAP=500 E_TTL=6h E_EPSS=false E_EPSS_INT=1h E_KEV=false E_KEV_INT=1h E_KEY=false
# apply_config: the base config plus the current settings, swapped in atomically
# as an editor would. The key reference is always present (so unlock delivers
# the file); E_KEY switches it on or off.
apply_config() {
  {
    cat "$scratch/init.yaml"
    printf 'integrations:\n  nvd:\n    enabled: %s\n    api_key: file:///run/secrets/enrich_nvd_key\n' "$E_KEY"
    if [ "$E_SECTION" = 1 ]; then
      printf 'enrichment:\n  nvd: {enabled: %s, daily_cap: %s, ttl: %s}\n' "$E_NVD" "$E_CAP" "$E_TTL"
      printf '  epss: {enabled: %s, interval: %s}\n  kev: {enabled: %s, interval: %s}\n' "$E_EPSS" "$E_EPSS_INT" "$E_KEV" "$E_KEV_INT"
    fi
  } >"$scratch/config/.new" && chmod 0644 "$scratch/config/.new" && mv "$scratch/config/.new" "$TT_CONFIG"
}
apply_config
if (cd "$repo_root" && go run ./cmd/threattracker config validate >/dev/null 2>"$scratch/validate.log"); then pass 'the starting config is valid'; else fail 'the starting config is valid'; redact <"$scratch/validate.log" | head -n 10; exit 1; fi

stack_up=1
echo "build: image, postgres and proxy (several minutes the first time)"
if "${compose[@]}" build >"$scratch/build.log" 2>&1; then pass 'build the e2e-tagged image and the proxy'; else fail 'build the e2e-tagged image and the proxy'; redact <"$scratch/build.log" | tail -n 40; exit 1; fi
if "$repo_root/scripts/unlock.sh" >"$scratch/unlock.log" 2>&1; then pass 'start and unlock the stack'; else fail 'start and unlock the stack'; redact <"$scratch/unlock.log" | tail -n 40; "${compose[@]}" logs --no-color --tail=40 2>&1 | redact; exit 1; fi
if "${compose[@]}" up -d --no-deps fixture >"$scratch/fixture.log" 2>&1; then pass 'start the fixture (NVD, EPSS, KEV and DNS on a public-range address)'; else fail 'start the fixture'; cat "$scratch/fixture.log"; exit 1; fi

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
if poll 30 bash -c 'docker logs "$0" 2>&1 | grep -q "vulnerability enrichment started"' "$worker_id"; then pass 'worker started enrichment'; else fail 'worker started enrichment'; docker logs --tail 20 "$worker_id" 2>&1 | redact; exit 1; fi

# ── Helpers ───────────────────────────────────────────────────────────────

sql() { docker exec -i --user postgres "$postgres_id" psql -X -q -A -t -w -v ON_ERROR_STOP=1 -U postgres -d threattracker -c "$1" 2>&1 | tr -d '\r'; }
# fx_log HOST: one line per request to HOST: "ms /path|/CVE key status n".
fx_log() { ctl "http://127.0.0.1:$ctl_port/ctl/log?host=$1"; }
fx_count() { fx_log "$1" | grep -c .; }
cve_count() { fx_log "${2:-nvd.test}" | grep -c " /$1 "; }
fx_ctl() { ctl "http://127.0.0.1:$ctl_port/ctl/$1" >/dev/null; }
fx_reset() { fx_ctl reset; }
# log_ge HOST N: the fixture has seen at least N requests for HOST. sql_is QUERY WANT: the query prints WANT.
log_ge() { [ "$(fx_count "$1")" -ge "$2" ]; }
log_gt() { [ "$(fx_count "$1")" -gt "$2" ]; }
nf_twice() { [ "$(cve_count CVE-2099-0001)" -ge 2 ]; }
sql_is() { [ "$(sql "$1")" = "$2" ]; }
# ms_of HOST N: the arrival time (ms) of the N-th request to HOST.
ms_of() { fx_log "$1" | sed -n "${2}p" | cut -d' ' -f1; }
# pace_stats WINDOW_MS: from a log on stdin, "most requests in any window, requests within 700 ms of the first".
pace_stats() {
  python3 -c '
import sys
w = int(sys.argv[1])
t = sorted(int(l.split()[0]) for l in sys.stdin if l.strip())
m = j = 0
for i in range(len(t)):
    while t[i] - t[j] >= w:
        j += 1
    m = max(m, i - j + 1)
print(m, sum(1 for x in t if x - t[0] < 700) if t else 0)' "$1"
}

# reset_data: everything off, no CVEs, no items, a clean fixture.
reset_data() {
  E_SECTION=1 E_NVD=false E_CAP=500 E_TTL=6h E_EPSS=false E_EPSS_INT=1h E_KEV=false E_KEV_INT=1h E_KEY=false
  apply_config
  sleep 3
  sql 'TRUNCATE tt.cves, tt.items, tt.integration_state CASCADE' >/dev/null
  fx_reset
}
add_cves() { local v='' c; for c in "$@"; do v="$v${v:+,}('$c')"; done; sql "INSERT INTO tt.cves (cve_id) VALUES $v ON CONFLICT DO NOTHING" >/dev/null; }
gen_cves() { sql "INSERT INTO tt.cves (cve_id) SELECT 'CVE-2098-' || lpad(g::text, 4, '0') FROM generate_series(1, $1) g ON CONFLICT DO NOTHING" >/dev/null; }
# row CVE: the NVD-derived columns as "v3|v4|severity|cwe|vendors|products".
row() { sql "SELECT coalesce(cvss_v3::text,'')||'|'||coalesce(cvss_v4::text,'')||'|'||coalesce(severity,'')||'|'||cwe::text||'|'||vendors::text||'|'||products::text FROM tt.cves WHERE cve_id='$1'"; }
snap_nvd() { sql "SELECT md5(string_agg(concat_ws('#', cve_id, cvss_v3, cvss_v4, severity, cwe::text, vendors::text, products::text), ';' ORDER BY cve_id)) FROM tt.cves"; }
snap_epss() { sql "SELECT md5(string_agg(concat_ws('#', cve_id, epss, epss_percentile), ';' ORDER BY cve_id)) FROM tt.cves"; }
snap_kev() { sql "SELECT md5(string_agg(concat_ws('#', cve_id, kev, kev_added_at), ';' ORDER BY cve_id)) FROM tt.cves"; }
last_error() { sql "SELECT coalesce(last_error, '') FROM tt.integration_state WHERE integration_id='$1'"; }
# worker_log_count: how many worker log lines contain the fixed string $1 (never prints the log).
worker_log_count() { docker logs "$worker_id" 2>&1 | grep -cF -- "$1"; }

# restart_worker: recreate the worker with the environment exported by the
# caller (TT_SRC_IMAGE, TT_E2E_BREAK, TT_NVD_URL), unlock it and wait for enrichment.
t_worker=0
restart_worker() {
  set_cfg_off
  if ! { "${compose[@]}" up -d --no-deps --force-recreate worker && "$repo_root/scripts/unlock.sh"; } >"$scratch/swap.log" 2>&1; then
    fail "restart the worker ($1)"; redact <"$scratch/swap.log" | tail -n 20; return 1
  fi
  worker_id=$(cid worker)
  if ! poll 60 bash -c 'docker logs "$0" 2>&1 | grep -q "vulnerability enrichment started"' "$worker_id"; then
    fail "the worker ($1) did not start enrichment within 60 s"; return 1
  fi
  t_worker=$(date +%s)
}
set_cfg_off() { E_NVD=false E_EPSS=false E_KEV=false E_KEY=false; apply_config; }
# swap_break FAULTS: the broken build with FAULTS switched on. swap_normal: the real one.
swap_break() {
  export TT_SRC_IMAGE="$project-broken:local" TT_E2E_BREAK="$1"
  unset TT_NVD_URL
  restart_worker "$1"
}
# swap_mirror: the real build, with the NVD lookup pointed at a host that is not the official one.
swap_mirror() {
  unset TT_SRC_IMAGE TT_E2E_BREAK
  export TT_NVD_URL=http://nvd2.test/rest/json/cves/2.0
  restart_worker 'mirror host'
}
swap_normal() {
  unset TT_SRC_IMAGE TT_E2E_BREAK TT_NVD_URL
  restart_worker normal
}

echo "build: the deliberately broken image"
if docker build -q --build-arg GO_TAGS="e2e brokensrc" -t "$project-broken:local" "$repo_root" >"$scratch/nb.log" 2>&1; then pass 'build the deliberately broken image'; else fail 'build the deliberately broken image'; redact <"$scratch/nb.log" | tail -n 20; exit 1; fi

# ── Scenario: everything is off by default ────────────────────────────────

scn_disabled() {
  reset_data
  E_SECTION=0
  apply_config
  gen_cves 5
  add_cves CVE-2021-44228 CVE-2024-3400
  sleep 9
  disabled_default="$(fx_count nvd.test) $(fx_count epss.test) $(fx_count kev.test)"
  E_SECTION=1
  apply_config # the section is there, all three disabled
  sleep 6
  disabled_explicit="$(fx_count nvd.test) $(fx_count epss.test) $(fx_count kev.test)"
  disabled_state=$(sql "SELECT count(*) FROM tt.integration_state")
}
chk_disabled_default() { last="requests (nvd epss kev): $disabled_default"; [ "$disabled_default" = '0 0 0' ]; }
chk_disabled_explicit() { last="requests (nvd epss kev): $disabled_explicit"; [ "$disabled_explicit" = '0 0 0' ]; }
chk_disabled_state() { last="integration_state rows: $disabled_state"; [ "$disabled_state" = 0 ]; }
leak_disabled() { last="requests (nvd epss kev): $disabled_default"; [ "$(fx_count nvd.test)" -ge 1 ] && [ "$(fx_count epss.test)" -ge 1 ] && [ "$(fx_count kev.test)" -ge 1 ]; }

# ── Scenario: values from each API; TTL; not-found caching ────────────────

values_done() { [ "$(sql "SELECT count(*) FROM tt.cves WHERE nvd_checked_at IS NOT NULL AND epss_updated_at IS NOT NULL AND kev_checked_at IS NOT NULL")" = 5 ]; }
scn_values() {
  reset_data
  add_cves CVE-2021-44228 CVE-2024-3400 CVE-2019-0708 CVE-2020-0001 CVE-2099-0001
  E_NVD=true E_EPSS=true E_KEV=true E_TTL=6h
  apply_config
  poll 60 values_done || true
  cnt_main=$(cve_count CVE-2021-44228)
  cnt_nf=$(cve_count CVE-2099-0001)
  sleep 4
  cnt_main2=$(cve_count CVE-2021-44228)
  cnt_nf2=$(cve_count CVE-2099-0001)
}
chk_row() { last=$(row "$1"); [ "$last" = "$2" ]; }
chk_log4shell() { chk_row CVE-2021-44228 '10.0||critical|{CWE-20,CWE-400,CWE-502}|{apache}|{log4j}'; }
chk_panos() { chk_row CVE-2024-3400 '10.0|8.7|high|{CWE-77}|{paloaltonetworks}|{pan-os}'; }
chk_bluekeep() { chk_row CVE-2019-0708 '9.8||critical|{CWE-416}|{microsoft}|{windows_7,windows_server_2008}'; }
chk_v2only() { chk_row CVE-2020-0001 '||medium|{}|{}|{}'; }
chk_cpe_short() { last="vendors named evil: $(sql "SELECT count(*) FROM tt.cves WHERE 'evil' = ANY(vendors) OR 'x' = ANY(products)")"; [ "$last" = 'vendors named evil: 0' ]; }
leak_cpe_short() { last="vendors named evil: $(sql "SELECT count(*) FROM tt.cves WHERE 'evil' = ANY(vendors)")"; [ "$(sql "SELECT count(*) FROM tt.cves WHERE 'evil' = ANY(vendors)")" -ge 1 ]; }
chk_notfound() { last=$(sql "SELECT nvd_status || '|' || coalesce(severity,'') || '|' || cwe::text FROM tt.cves WHERE cve_id='CVE-2099-0001'"); [ "$last" = 'not_found||{}' ]; }
chk_epss_values() {
  last="$(sql "SELECT epss::text||'/'||epss_percentile::text FROM tt.cves WHERE cve_id='CVE-2021-44228'") $(sql "SELECT epss::text||'/'||epss_percentile::text FROM tt.cves WHERE cve_id='CVE-2024-3400'")"
  [ "$last" = '0.97565/0.99961 0.94312/0.99880' ]
}
chk_epss_unknown() { last=$(sql "SELECT string_agg(cve_id, ',' ORDER BY cve_id) FROM tt.cves WHERE epss IS NULL"); [ "$last" = CVE-2099-0001 ]; }
kev_of() { sql "SELECT kev::text||'|'||coalesce(to_char(kev_added_at AT TIME ZONE 'UTC','YYYY-MM-DD'),'') FROM tt.cves WHERE cve_id='$1'"; }
chk_kev_values() {
  last="$(kev_of CVE-2021-44228) $(kev_of CVE-2024-3400) $(kev_of CVE-2019-0708)"
  [ "$last" = 'true|2021-12-10 true|2024-04-12 false|' ]
}
chk_state_rows() {
  last=$(sql "SELECT string_agg(integration_id || ':' || (calls_today >= 1)::text || ':' || coalesce(last_error, '-'), ' ' ORDER BY integration_id) FROM tt.integration_state")
  [ "$last" = 'enrichment-epss:true:- enrichment-kev:true:- enrichment-nvd:true:-' ]
}
chk_no_key_sent() { last=$(fx_log nvd.test | cut -d' ' -f3 | sort | uniq -c | tr -s ' ' | tr '\n' ' '); [ "$(fx_log nvd.test | cut -d' ' -f3 | sort -u)" = none ] && [ "$(fx_count nvd.test)" -ge 5 ]; }
chk_no_requery_in_ttl() { last="44228: $cnt_main then $cnt_main2; not-found: $cnt_nf then $cnt_nf2"; [ "$cnt_main" = 1 ] && [ "$cnt_main2" = 1 ] && [ "$cnt_nf" = 1 ] && [ "$cnt_nf2" = 1 ]; }
# After the TTL a CVE is asked about again: the fixture now answers 9.1 for 44228.
scn_ttl() {
  fx_ctl 'bump?v=9.1'
  poll 60 sql_is "SELECT cvss_v3 FROM tt.cves WHERE cve_id='CVE-2021-44228'" 9.1 || true
  cnt_main3=$(cve_count CVE-2021-44228)
  cnt_nf3=$(poll 30 nf_twice && cve_count CVE-2099-0001)
}
chk_requery_after_ttl() { last="44228: $cnt_main3 requests, score $(sql "SELECT cvss_v3 FROM tt.cves WHERE cve_id='CVE-2021-44228'"); not-found: $cnt_nf3"; [ "$cnt_main3" -ge 2 ] && [ "$(sql "SELECT cvss_v3 FROM tt.cves WHERE cve_id='CVE-2021-44228'")" = 9.1 ] && [ "${cnt_nf3:-0}" -ge 2 ]; }
leak_nottl() { last="44228 requests $cnt_main2 within the TTL"; [ "$cnt_main2" -ge 2 ]; }
leak_nonotfound() { last="not-found CVE requests $cnt_nf2 within the TTL"; [ "$cnt_nf2" -ge 2 ]; }

# ── Scenario: hostile NVD answers store nothing ───────────────────────────

# backdate: every CVE is due for another lookup.
backdate() { sql "UPDATE tt.cves SET nvd_checked_at = now() - interval '30 days'" >/dev/null; }
# hostile_nvd MODE: the fixture answers MODE; wait for a batch of requests and look.
hostile_before=
hostile_after=
hostile_nvd() {
  hostile_before=$(snap_nvd)
  local n0
  n0=$(fx_count nvd.test)
  fx_ctl "mode?nvd=$1"
  backdate
  poll 45 log_ge nvd.test $((n0 + 5)) || true
  sleep 2
  hostile_after=$(snap_nvd)
}
chk_hostile_same() { last="before=$hostile_before after=$hostile_after"; [ -n "$hostile_before" ] && [ "$hostile_before" = "$hostile_after" ]; }
chk_err_parse() { last=$(last_error enrichment-nvd); case $last in parse:*) true ;; *) false ;; esac; }
chk_err_too_large() { last=$(last_error enrichment-nvd); [ "$last" = too_large ]; }
chk_no_marker() {
  last="db: $(sql "SELECT count(*) FROM tt.integration_state WHERE last_error LIKE '%SERVER-TEXT-MARKER%'") logs: $(worker_log_count SERVER-TEXT-MARKER)"
  [ "$last" = 'db: 0 logs: 0' ]
}
chk_v3_kept() { last=$(sql "SELECT cvss_v3 FROM tt.cves WHERE cve_id='CVE-2021-44228'"); [ "$last" = 9.1 ]; }
leak_badscore() { last=$(sql "SELECT cvss_v3 FROM tt.cves WHERE cve_id='CVE-2021-44228'"); [ "$last" = 11.5 ]; }
leak_nullwipe() { last=$(sql "SELECT count(*) FROM tt.cves WHERE cve_id='CVE-2021-44228' AND cvss_v3 IS NULL AND severity IS NULL"); [ "$last" = 1 ]; }
leak_errtext() { last=$(last_error enrichment-nvd); case $last in *SERVER-TEXT-MARKER*) true ;; *) false ;; esac; }

# ── Scenario: the key goes only to the official NVD host ──────────────────

scn_key() {
  reset_data
  # The configuration first, then the CVEs: a build that ignores "enabled" would
  # otherwise look the CVEs up at once, before the key is switched on.
  E_NVD=true E_EPSS=true E_KEV=true E_KEY=true E_TTL=7d
  apply_config
  sleep 2
  add_cves CVE-2021-44228 CVE-2024-3400 CVE-2019-0708 CVE-2020-0001 CVE-2099-0001
  poll 60 values_done || true
  sleep 1
}
chk_key_official() {
  last="$(fx_log nvd.test | cut -d' ' -f3 | sort | uniq -c | tr -s ' ' | tr '\n' ' ')"
  [ "$(fx_log nvd.test | cut -d' ' -f3 | sort -u)" = ok ] && [ "$(fx_count nvd.test)" -ge 5 ]
}
chk_key_not_elsewhere() {
  last="epss: $(fx_log epss.test | cut -d' ' -f3 | sort -u | tr '\n' ' ') kev: $(fx_log kev.test | cut -d' ' -f3 | sort -u | tr '\n' ' ')"
  [ "$last" = 'epss: none  kev: none ' ] && [ "$(fx_count epss.test)" -ge 1 ] && [ "$(fx_count kev.test)" -ge 1 ]
}
chk_key_not_logged() {
  last="logs: $(worker_log_count "$nvd_key") db: $(sql "SELECT count(*) FROM tt.integration_state WHERE last_error LIKE '%$nvd_key%'")"
  [ "$last" = 'logs: 0 db: 0' ]
}
# The mirror checks are only meaningful when the worker holds the key: a worker
# that never got it would send none anywhere.
key_held() { [ "$(worker_log_count 'integration key is not available')" = 0 ]; }
chk_key_mirror() {
  last="requests: $(fx_count nvd2.test) keys: $(fx_log nvd2.test | cut -d' ' -f3 | sort -u | tr '\n' ' ') key held: $(key_held && echo yes || echo no)"
  key_held && [ "$(fx_count nvd2.test)" -ge 5 ] && [ "$(fx_log nvd2.test | cut -d' ' -f3 | sort -u)" = none ]
}
leak_key_mirror() {
  last="requests: $(fx_count nvd2.test) keys: $(fx_log nvd2.test | cut -d' ' -f3 | sort -u | tr '\n' ' ') key held: $(key_held && echo yes || echo no)"
  key_held && [ "$(fx_count nvd2.test)" -ge 5 ] && [ "$(fx_log nvd2.test | cut -d' ' -f3 | sort -u)" = ok ]
}

# ── Scenario: pacing (no key: 5 per window; with a key: 50) ───────────────

pace_stat=
scn_pace() { # N KEY
  reset_data
  gen_cves "$1"
  E_NVD=true E_KEY=$2 E_TTL=7d
  apply_config
  poll 60 log_ge nvd.test "$1" || true
  pace_stat=$(fx_log nvd.test | head -n "$1" | pace_stats $((window_ms - 200)))
}
chk_pace_nokey() { last="(most in any 2.8 s window, burst) = $pace_stat"; [ "$pace_stat" = '5 5' ]; }
chk_pace_key() { local m b; last="(most in any 2.8 s window, burst) = $pace_stat"; read -r m b <<<"$pace_stat"; [ "$m" -le 50 ] && [ "$m" -ge 45 ]; }
leak_nopace() { local m b; last="(most in any 2.8 s window, burst) = $pace_stat"; read -r m b <<<"$pace_stat"; [ "$m" -gt 5 ]; }

# ── Scenario: priority to the CVEs of the newest items ────────────────────

scn_priority() {
  reset_data
  # One transaction: the CVEs, the items and their links appear together. If the
  # worker saw the CVEs alone (enrichment can still be on from the scenario before,
  # as reset_data only waits 3 s for the config reload) it would order them by id,
  # newest id first, and look up 0001, 0002, 0003.
  # The items are stored as already extracted (extracted_version above any real
  # one): their text names no CVE, so the worker's extraction backfill would
  # otherwise delete these links at its next tick, which leaves the same wrong order.
  sql "BEGIN;
    INSERT INTO tt.cves (cve_id) VALUES ('CVE-2098-0003'), ('CVE-2098-0002'), ('CVE-2098-0001') ON CONFLICT DO NOTHING;
    INSERT INTO tt.items (source_id, canonical_url, url_hash, content_hash, title, title_norm, text_sanitized, fetched_at, extracted_version) VALUES
    ('fx-enrich', 'http://x.test/old', sha256(convert_to('old', 'UTF8')), sha256(convert_to('oldc', 'UTF8')), 'old', 'old', 'x', now() - interval '10 seconds', 2147483647),
    ('fx-enrich', 'http://x.test/new', sha256(convert_to('new', 'UTF8')), sha256(convert_to('newc', 'UTF8')), 'new', 'new', 'x', now(), 2147483647);
    INSERT INTO tt.item_cves (item_id, item_fetched_at, cve_id)
    SELECT i.id, i.fetched_at, c.id FROM tt.items i JOIN tt.cves c ON (i.canonical_url = 'http://x.test/old' AND c.cve_id = 'CVE-2098-0001') OR (i.canonical_url = 'http://x.test/new' AND c.cve_id = 'CVE-2098-0002');
    COMMIT;" >/dev/null
  E_NVD=true E_TTL=7d
  apply_config
  poll 30 log_ge nvd.test 3 || true
}
chk_priority() {
  local got
  got=$(fx_log nvd.test | head -n 3 | cut -d' ' -f2 | tr '\n' ' ')
  # On a failure, show every request (ms, path) and what the worker could see.
  last="$got; requests: $(fx_log nvd.test | cut -d' ' -f1,2 | tr '\n' ';'); rows: $(sql "SELECT string_agg(c.id || ':' || c.cve_id || ':' || coalesce((SELECT to_char(max(ic.item_fetched_at), 'HH24:MI:SS.MS') FROM tt.item_cves ic WHERE ic.cve_id = c.id), '-') || ':' || coalesce(to_char(c.nvd_checked_at, 'HH24:MI:SS.MS'), '-'), ' ' ORDER BY c.id) FROM tt.cves c")"
  [ "$got" = '/CVE-2098-0002 /CVE-2098-0001 /CVE-2098-0003 ' ]
}

# ── Scenario: the daily cap (needs a freshly started worker: a day is 60 s) ─

cap_n=
cap_state=
cap_late=
scn_cap() {
  reset_data
  gen_cves 40
  E_NVD=true E_CAP=10 E_TTL=7d
  apply_config
  poll 30 log_ge nvd.test 10 || true
  sleep 7
  cap_n=$(fx_count nvd.test)
  cap_state=$(sql "SELECT calls_today FROM tt.integration_state WHERE integration_id='enrichment-nvd'")
  cap_late=$(($(date +%s) - t_worker))
}
chk_cap() { last="requests $cap_n, calls_today $cap_state, $cap_late s after the worker started (a day is 60 s)"; [ "$cap_n" = 10 ] && [ "$cap_state" = 10 ] && [ "$cap_late" -lt 55 ]; }
chk_cap_resets() { poll 80 log_gt nvd.test 10; last="requests $(fx_count nvd.test) after the next day began"; }
leak_nocap() { last="requests $cap_n against a cap of 10"; [ "$cap_n" -gt 10 ]; }

# ── Scenario: 429 with Retry-After, and 403, back off ─────────────────────

throttle_gap=0 throttle_code=
scn_throttle() { # CODE RETRY
  reset_data
  gen_cves 3
  fx_ctl "throttle?n=1&code=$1&retry=$2"
  E_NVD=true E_TTL=7d
  apply_config
  poll 30 log_ge nvd.test 2 || true
  throttle_code=$(fx_log nvd.test | sed -n 1p | cut -d' ' -f4)
  throttle_gap=$(($(ms_of nvd.test 2) - $(ms_of nvd.test 1)))
}
chk_429_wait() { last="first answer $throttle_code, the next request came $throttle_gap ms later (Retry-After: 8 s)"; [ "$throttle_code" = 429 ] && [ "$throttle_gap" -ge 7500 ]; }
chk_403_wait() { last="first answer $throttle_code, the next request came $throttle_gap ms later (no Retry-After; the window is 3 s)"; [ "$throttle_code" = 403 ] && [ "$throttle_gap" -ge 2800 ] && [ "$throttle_gap" -le 7500 ]; }
chk_429_status() {
  fx_ctl reset
  reset_data
  gen_cves 3
  fx_ctl 'throttle?n=1&code=429&retry=8'
  E_NVD=true E_TTL=7d
  apply_config
  poll 6 sql_is "SELECT last_error FROM tt.integration_state WHERE integration_id='enrichment-nvd'" 'http_status: HTTP 429'
  last=$(last_error enrichment-nvd)
  [ "$last" = 'http_status: HTTP 429' ]
}
leak_retryafter() { last="first answer $throttle_code, the next request came $throttle_gap ms later (Retry-After: 8 s)"; [ "$throttle_code" = 429 ] && [ "$throttle_gap" -lt 6000 ]; }

# ── Scenario: EPSS batches and hostile answers ────────────────────────────

scn_epss() {
  reset_data
  gen_cves 120
  E_EPSS=true E_EPSS_INT=1h
  apply_config
  poll 40 sql_is 'SELECT count(*) FROM tt.cves WHERE epss IS NOT NULL' 120 || true
}
chk_epss_all() { last="$(sql 'SELECT count(*) FROM tt.cves WHERE epss IS NOT NULL') stored, $(sql 'SELECT count(*) FROM tt.cves WHERE epss > 1 OR epss_percentile > 1 OR epss < 0') out of range"; [ "$last" = '120 stored, 0 out of range' ]; }
chk_epss_batches() { last="first three requests named $(fx_log epss.test | head -n 3 | cut -d' ' -f5 | tr '\n' ' ')CVEs; largest $(fx_log epss.test | cut -d' ' -f5 | sort -n | tail -n 1)"; [ "$(fx_log epss.test | head -n 3 | cut -d' ' -f5 | tr '\n' ' ')" = '50 50 20 ' ] && [ "$(fx_log epss.test | cut -d' ' -f5 | sort -n | tail -n 1)" = 50 ]; }
leak_epss_batch() { last="first request named $(fx_log epss.test | head -n 1 | cut -d' ' -f5) CVEs"; [ "$(fx_log epss.test | head -n 1 | cut -d' ' -f5)" -gt 50 ]; }
hostile_epss() { # MODE
  epss_before=$(snap_epss)
  local n0
  n0=$(fx_count epss.test)
  fx_ctl "mode?epss=$1"
  poll 30 log_ge epss.test $((n0 + 3)) || true
  sleep 1
  epss_after=$(snap_epss)
}
chk_epss_same() { last="before=$epss_before after=$epss_after"; [ -n "$epss_before" ] && [ "$epss_before" = "$epss_after" ]; }
chk_epss_err() { last=$(last_error enrichment-epss); case $last in parse:*) true ;; *) false ;; esac; }
leak_epss_range() { last=$(sql "SELECT count(*) FROM tt.cves WHERE epss > 1"); [ "$last" -ge 1 ]; }
epss_early=
scn_epss_early() {
  reset_data
  gen_cves 3
  E_EPSS=true E_EPSS_INT=30d
  apply_config
  poll 30 sql_is 'SELECT count(*) FROM tt.cves WHERE epss IS NOT NULL' 3 || true
  epss_early="$(fx_count epss.test)"
  add_cves CVE-2098-0900
  poll 30 sql_is "SELECT count(*) FROM tt.cves WHERE epss IS NOT NULL AND cve_id='CVE-2098-0900'" 1 || true
}
chk_epss_early() { last="requests before $epss_early, after $(fx_count epss.test); new CVE scored: $(sql "SELECT count(*) FROM tt.cves WHERE epss IS NOT NULL AND cve_id='CVE-2098-0900'")"; [ "$epss_early" = 1 ] && [ "$(fx_count epss.test)" = 2 ] && [ "$(sql "SELECT count(*) FROM tt.cves WHERE epss IS NOT NULL AND cve_id='CVE-2098-0900'")" = 1 ]; }

# ── Scenario: KEV adds, removals and damaged catalogs ─────────────────────

scn_kev() {
  reset_data
  add_cves CVE-2021-44228 CVE-2024-3400 CVE-2019-0708
  E_KEV=true E_KEV_INT=1h
  apply_config
  poll 30 sql_is 'SELECT count(*) FROM tt.cves WHERE kev' 2 || true
}
chk_kev_initial() { last="$(kev_of CVE-2021-44228) $(kev_of CVE-2024-3400) $(kev_of CVE-2019-0708)"; [ "$last" = 'true|2021-12-10 true|2024-04-12 false|' ]; }
scn_kev_change() {
  fx_ctl 'kev?list=CVE-2024-3400:2024-04-12,CVE-2019-0708:2022-03-01'
  poll 30 sql_is "SELECT kev FROM tt.cves WHERE cve_id='CVE-2019-0708'" t || true
  sleep 1
}
chk_kev_changed() { last="$(kev_of CVE-2021-44228) $(kev_of CVE-2024-3400) $(kev_of CVE-2019-0708)"; [ "$last" = 'false| true|2024-04-12 true|2022-03-01' ]; }
leak_kev_keep() { last="$(kev_of CVE-2021-44228)"; [ "$last" = 'true|2021-12-10' ]; }
kev_before=
kev_after=
hostile_kev() { # MODE
  kev_before=$(snap_kev)
  local n0
  n0=$(fx_count kev.test)
  fx_ctl "mode?kev=$1"
  poll 30 log_ge kev.test $((n0 + 1)) || true
  sleep 1.5
  kev_after=$(snap_kev)
}
chk_kev_same() { last="before=$kev_before after=$kev_after error=$(last_error enrichment-kev)"; [ -n "$kev_before" ] && [ "$kev_before" = "$kev_after" ]; }
chk_kev_err() { last=$(last_error enrichment-kev); case $last in parse:*) true ;; *) false ;; esac; }
scn_kev_shrink() {
  fx_ctl 'mode?kev=normal'
  fx_ctl 'kev?list=CVE-2024-3400:2024-04-12,CVE-2019-0708:2022-03-01'
  sleep 4
  sql "INSERT INTO tt.cves (cve_id, kev, kev_added_at) SELECT 'CVE-2098-' || lpad(g::text, 4, '0'), true, now() FROM generate_series(1001, 1030) g" >/dev/null
  kev_before=$(snap_kev)
  fx_ctl 'kev?list=CVE-2024-3400:2024-04-12'
  sleep 8
  kev_after=$(snap_kev)
}
chk_kev_shrink() { last="flagged $(sql 'SELECT count(*) FROM tt.cves WHERE kev'); error: $(last_error enrichment-kev)"; [ "$(sql 'SELECT count(*) FROM tt.cves WHERE kev')" = 32 ] && [ "$kev_before" = "$kev_after" ] && chk_kev_err; }
# A catalog the size of the real one (filler entries) or a tiny one, against three flagged CVEs.
scn_kev_base() {
  reset_data
  add_cves CVE-2021-44228 CVE-2024-3400 CVE-2019-0708
  fx_ctl 'kev?list=CVE-2021-44228:2021-12-10,CVE-2024-3400:2024-04-12,CVE-2019-0708:2022-03-01'
  E_KEV=true E_KEV_INT=1h
  apply_config
  poll 30 sql_is 'SELECT count(*) FROM tt.cves WHERE kev' 3 || true
  kev_ts=$(sql "SELECT max(kev_checked_at) FROM tt.cves")
}
kev_ts=
kev_phase() { # MODE LIST: the catalog becomes this; wait for a run or two
  kev_before=$(snap_kev)
  local n0
  n0=$(fx_count kev.test)
  fx_ctl "mode?kev=$1"
  fx_ctl "kev?list=$2"
  poll 30 log_ge kev.test $((n0 + 1)) || true
  sleep 2.5
  kev_after=$(snap_kev)
}
kev_flags() { sql 'SELECT count(*) FROM tt.cves WHERE kev'; }
scn_kev_small() { scn_kev_base; kev_phase small 'CVE-2097-9999:2024-01-01'; }
scn_kev_clearall() { scn_kev_base; kev_phase normal 'CVE-2097-9999:2024-01-01'; }
chk_kev_kept3() { last="flagged $(kev_flags) (of 3); error: $(last_error enrichment-kev)"; [ "$(kev_flags)" = 3 ] && [ "$kev_before" = "$kev_after" ] && chk_kev_err; }
leak_kev_cleared() { last="flagged $(kev_flags) after the catalog"; [ "$(kev_flags)" = 0 ]; }
scn_kev_baddate() { scn_kev_base; kev_phase normal 'CVE-2021-44228:notadate,CVE-2024-3400:,CVE-2019-0708:2022-13-45'; }
chk_kev_baddate() {
  last="$(kev_of CVE-2021-44228) $(kev_of CVE-2024-3400) $(kev_of CVE-2019-0708); checked again: $(sql "SELECT count(*) FROM tt.cves WHERE kev_checked_at > '$kev_ts'::timestamptz")"
  [ "$last" = 'true|2021-12-10 true|2024-04-12 true|2022-03-01; checked again: 3' ]
}
leak_kev_baddate() { last="$(kev_of CVE-2021-44228) $(kev_of CVE-2024-3400) $(kev_of CVE-2019-0708)"; [ "$(kev_of CVE-2021-44228)" = 'true|' ]; }
leak_kev_empty() { last="flagged after an empty catalog: $(sql 'SELECT count(*) FROM tt.cves WHERE kev')"; [ "$(sql 'SELECT count(*) FROM tt.cves WHERE kev')" = 0 ]; }

# ── Scenario: a request that cannot be counted is not sent ────────────────

acct_n=
scn_acct() {
  reset_data
  gen_cves 5
  add_cves CVE-2021-44228
  # Every write to integration_state is refused, as a failing disk or a lost
  # connection would do it: reads still work, so the lookups can see the CVEs.
  # shellcheck disable=SC2016 # the $$ and $m$ are PostgreSQL dollar quotes
  sql 'CREATE OR REPLACE FUNCTION tt.e2e_deny() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION $m$e2e: write refused$m$; END $$;
    CREATE TRIGGER e2e_deny BEFORE INSERT OR UPDATE ON tt.integration_state FOR EACH ROW EXECUTE FUNCTION tt.e2e_deny()' >/dev/null
  E_NVD=true E_EPSS=true E_KEV=true E_TTL=7d
  apply_config
  sleep 14
  acct_n="$(fx_count nvd.test) $(fx_count epss.test) $(fx_count kev.test)"
  acct_logged=$(worker_log_count 'could not count a call')
  # The same stack with the writes allowed again does send them: the zero above
  # was the refusal, not a stalled lookup.
  sql 'DROP TRIGGER e2e_deny ON tt.integration_state' >/dev/null
  poll 60 acct_resumed || true
  acct_after="$(fx_count nvd.test) $(fx_count epss.test) $(fx_count kev.test)"
}
acct_logged=0
acct_after=
acct_resumed() { [ "$(fx_count nvd.test)" -ge 1 ] && [ "$(fx_count epss.test)" -ge 1 ] && [ "$(fx_count kev.test)" -ge 1 ]; }
chk_acct() { last="requests (nvd epss kev) while the count could not be saved: $acct_n; refusals logged: $acct_logged"; [ "$acct_n" = '0 0 0' ] && [ "$acct_logged" -ge 1 ]; }
chk_acct_resumes() { last="requests (nvd epss kev) once writes work again: $acct_after"; acct_resumed; }
leak_acct() { local a b c; last="requests (nvd epss kev) while the count could not be saved: $acct_n"; read -r a b c <<<"$acct_n"; [ "$a" -ge 1 ] && [ "$b" -ge 1 ] && [ "$c" -ge 1 ]; }

# ── Scenario: the provider's size limit applies while the body is read ────

epss_stall_err=
epss_stall_reqs=0
scn_epss_stall() {
  scn_epss
  epss_before=$(snap_epss)
  local n0
  n0=$(fx_count epss.test)
  fx_ctl 'mode?epss=stall'
  # The fixture sends 3 MiB and then hangs (for 45 s). The worker's own request
  # timeout is 40 s, so a refusal inside 25 s can only be the 2 MiB limit hit
  # while reading.
  poll 25 sql_is "SELECT coalesce(last_error, '') FROM tt.integration_state WHERE integration_id='enrichment-epss'" too_large || true
  epss_stall_err=$(last_error enrichment-epss)
  epss_stall_reqs=$(($(fx_count epss.test) - n0))
  epss_after=$(snap_epss)
  fx_ctl 'mode?epss=normal'
}
chk_epss_stall() { last="status '$epss_stall_err' after $epss_stall_reqs request(s); before=$epss_before after=$epss_after"; [ "$epss_stall_err" = too_large ] && [ "$epss_stall_reqs" -ge 1 ] && [ "$epss_before" = "$epss_after" ]; }
leak_epss_late() { last="status '$epss_stall_err' after $epss_stall_reqs request(s) (the body was still arriving)"; [ "$epss_stall_reqs" -ge 1 ] && [ "$epss_stall_err" != too_large ]; }

# ── Scenario: a change of configuration takes effect without a restart ────

reload_a=
reload_b=
reload_c=
scn_reload() {
  reset_data
  gen_cves 60
  E_NVD=true E_TTL=7d
  apply_config
  poll 30 log_ge nvd.test 5 || true
  E_NVD=false
  apply_config
  sleep 2
  reload_a=$(fx_count nvd.test)
  sleep 8 # more than two windows: a lookup still running would add requests
  reload_b=$(fx_count nvd.test)
  E_NVD=true
  apply_config
  poll 20 log_gt nvd.test "$reload_b" || true
  reload_c=$(fx_count nvd.test)
}
chk_reload() { last="requests when turned off: $reload_a, 8 s later: $reload_b, after turning it on again: $reload_c"; [ "$reload_a" -ge 5 ] && [ "$reload_b" = "$reload_a" ] && [ "$reload_c" -gt "$reload_b" ]; }

# ── Run: the real build ───────────────────────────────────────────────────

if want disabled; then
  echo "scenario: everything is off by default"
  scn_disabled
  check 'with no enrichment section no request is made to the NVD, EPSS or KEV (9 s, CVEs waiting)' chk_disabled_default
  check 'with the section present and all three disabled no request is made' chk_disabled_explicit
  check 'a disabled enrichment leaves no integration_state row' chk_disabled_state

fi

if want values; then
  echo "scenario: values from each API"
  scn_values
  check 'CVE-2021-44228: CVSS 3.1 from the Primary entry, CWE ids deduplicated (placeholder dropped), CPE vendor and product lower-cased and deduplicated (non-vulnerable, wildcard and malformed matches left out)' chk_log4shell
  check 'CVE-2024-3400: CVSS 3.1 and 4.0 stored; severity follows the newest version (4.0 = high, not the 3.1 critical); the fixture label is ignored' chk_panos
  check 'CVE-2019-0708: CVSS 3.0 stored as v3, severity from it; products from CPE' chk_bluekeep
  check 'a short CPE (cpe:2.3:a:evil:x) is dropped: no vendor or product from it' chk_cpe_short
  check 'CVE-2020-0001: a CVSS 2.0-only CVE has no v3/v4 and a v2 severity band' chk_v2only
  check 'a CVE the NVD does not know is cached as not_found with nothing stored' chk_notfound
  check 'EPSS score and percentile stored for the scored CVEs' chk_epss_values
  check 'a CVE EPSS has no score for keeps a null score' chk_epss_unknown
  check 'KEV: listed CVEs flagged with the date added, others not' chk_kev_values
  check 'integration_state has a row per lookup with calls counted and no error' chk_state_rows
  check 'with no key configured every NVD request goes without one' chk_no_key_sent
  check 'no CVE is asked about again inside the TTL (also not-found), 3 s apart' chk_no_requery_in_ttl
  scn_ttl
  check 'after the TTL a CVE is asked about again (and the new value is stored); so is a not-found one' chk_requery_after_ttl

  echo "scenario: hostile NVD answers"
  hostile_nvd garbage
  check 'a truncated JSON answer stores nothing (every stored value kept)' chk_hostile_same
  check 'its status is a category, with none of the server text' chk_err_parse
  check 'no server text in integration_state or the worker log' chk_no_marker
  hostile_nvd oversize
  check 'an 11 MiB answer stores nothing' chk_hostile_same
  check 'its status is the category too_large' chk_err_too_large
  hostile_nvd badscore
  check 'a CVSS score of 11.5 stores nothing and the old score stays' chk_hostile_same
  check 'the old score is still 9.1' chk_v3_kept
  hostile_nvd nometrics
  check 'a valid answer without metrics never overwrites stored values with nothing' chk_hostile_same
  fx_ctl 'mode?nvd=normal'

fi

if want key; then
  echo "scenario: the key goes only to the official NVD host"
  scn_key
  check 'with a key configured every NVD request to the official host carries it' chk_key_official
  check 'the key never goes to the EPSS or KEV hosts' chk_key_not_elsewhere
  check 'the key is in neither the worker log nor integration_state' chk_key_not_logged
  swap_mirror && scn_key
  check 'against a host that is not the official one (nvd2.test) no key is sent' chk_key_mirror

fi

if want pace; then
  echo "scenario: pacing"
  swap_normal
  scn_pace 16 false
  check 'no key: at most 5 requests in any 3 s window, and the first 5 go at once' chk_pace_nokey
  scn_pace 60 true
  check 'with a key: up to 50 requests in a window (not 5), never more' chk_pace_key
  scn_priority
  check 'the CVEs of the newest items are looked up first (new item, old item, no item)' chk_priority

fi

if want throttle; then
  echo "scenario: back-off"
  scn_throttle 429 8
  check 'a 429 with Retry-After: 8 holds the next request back at least 7.5 s' chk_429_wait
  check 'while backing off the status says http_status: HTTP 429' chk_429_status
  scn_throttle 403 0
  check 'a 403 without Retry-After backs off about a window (2.8 s to 7.5 s)' chk_403_wait

fi

if want epss; then
  echo "scenario: EPSS"
  scn_epss
  check 'EPSS: 120 CVEs scored, all within 0 to 1' chk_epss_all
  check 'EPSS: one request per batch of at most 50 CVEs (50, 50, 20)' chk_epss_batches
  hostile_epss garbage
  check 'an EPSS answer that is not JSON stores nothing' chk_epss_same
  check 'its status is a category' chk_epss_err
  hostile_epss badvalue
  check 'an EPSS entry of 1.7 is dropped (the others are kept, nothing changes)' chk_epss_same
  check 'and the run says so (a category)' chk_epss_err
  fx_ctl 'mode?epss=normal'
  scn_epss_stall
  check 'an EPSS answer over its 2 MiB limit is refused while it is still arriving (too_large within 25 s, the body hangs after 3 MiB) and stores nothing' chk_epss_stall
  scn_epss_early
  check 'a CVE that arrives after the run is scored by an early run, before the next interval' chk_epss_early

fi

if want kev; then
  echo "scenario: KEV"
  scn_kev
  check 'KEV: the catalog flags its CVEs with the date added' chk_kev_initial
  scn_kev_change
  check 'KEV: a CVE removed from the catalog is cleared, a new one flagged, the rest kept' chk_kev_changed
  hostile_kev garbage
  check 'a catalog that is not JSON changes nothing' chk_kev_same
  check 'its status is a category' chk_kev_err
  hostile_kev empty
  check 'a catalog with no entries changes nothing' chk_kev_same
  hostile_kev badshape
  check 'a catalog of the wrong shape changes nothing' chk_kev_same
  scn_kev_shrink
  check 'a catalog that would clear most of 30+ flagged CVEs is refused' chk_kev_shrink
  scn_kev_small
  check 'a 1-entry catalog against 3 flagged CVEs clears nothing; the status is a category' chk_kev_kept3
  scn_kev_clearall
  check 'a full-size catalog that lists none of 3 flagged CVEs clears nothing; the status is a category' chk_kev_kept3
  scn_kev_baddate
  check 'a missing, malformed or out-of-range dateAdded keeps the stored date and the flag (the CVE stays listed)' chk_kev_baddate

fi

if want reload; then
  echo "scenario: a change of configuration needs no restart"
  scn_reload
  check 'turning the NVD lookup off stops its requests; turning it on again resumes them, with no restart' chk_reload

fi

if want acct; then
  echo "scenario: a request that cannot be counted is not sent"
  swap_normal
  scn_acct
  check 'with every write to integration_state refused, no NVD, EPSS or KEV request is sent (and the refusal is logged)' chk_acct
  check 'once writes work again the three lookups send their requests' chk_acct_resumes

fi

if want cap; then
  echo "scenario: the daily cap (restarting the worker so a day starts now)"
  swap_normal
  scn_cap
  check 'daily_cap: 10 stops the lookup at exactly 10 requests within the day' chk_cap
  check 'the cap lifts when the next day begins' chk_cap_resets

fi

# ── Negative runs: the same checks against deliberately broken builds ─────

echo "negative: ignoring enabled, and the key to any host"
if want n-disable && swap_break nodisable,bindcreds; then
  scn_disabled
  expect_leak 'with the enabled switch ignored, requests go out with nothing configured' leak_disabled
  export TT_NVD_URL=http://nvd2.test/rest/json/cves/2.0
  restart_worker 'nodisable,bindcreds mirror' && scn_key
  expect_leak 'with the official-host binding removed, the key goes to a mirror host' leak_key_mirror
fi
echo "negative: no pacing, no Retry-After"
if want n-pace && swap_break nopace,noretryafter; then
  scn_pace 16 false
  expect_leak 'with pacing removed, more than 5 requests go out in one window' leak_nopace
  scn_throttle 429 8
  expect_leak 'with Retry-After ignored, the next request follows after the plain back-off only' leak_retryafter
fi
echo "negative: no daily cap"
if want n-cap && swap_break nocap; then
  scn_cap
  expect_leak 'with the cap removed, more than 10 requests go out in the day' leak_nocap
fi
echo "negative: no TTL, no not-found caching"
if want n-ttl && swap_break nottl,nonotfound; then
  scn_values
  expect_leak 'with the TTL ignored, a CVE is asked about again inside it' leak_nottl
  expect_leak 'with not-found caching removed, an unknown CVE is asked about again' leak_nonotfound
fi
echo "negative: no validation, null overwrite, server text in the status"
if want n-validate && swap_break novalidate,nullwipe,errtext,cpeshort; then
  scn_values
  expect_leak 'with the CPE structure check removed, a short CPE (cpe:2.3:a:evil:x) gives a vendor' leak_cpe_short
  hostile_nvd badscore
  expect_leak 'with range checks removed, a CVSS score of 11.5 is stored' leak_badscore
  hostile_nvd nometrics
  expect_leak 'with the overwrite guard removed, an answer without metrics wipes stored values' leak_nullwipe
  hostile_nvd garbage
  expect_leak 'with the category rule removed, the server text is stored in the status' leak_errtext
  fx_ctl 'mode?nvd=normal'
  scn_epss
  hostile_epss badvalue
  expect_leak 'with range checks removed, an EPSS score of 1.7 is stored' leak_epss_range
fi
echo "negative: one unbounded EPSS request"
if want n-batch && swap_break epss-batch; then
  scn_epss
  expect_leak 'with batching removed, one request names all 120 CVEs' leak_epss_batch
fi
echo "negative: KEV removals ignored"
if want n-kevkeep && swap_break kev-keep; then
  scn_kev
  scn_kev_change
  expect_leak 'with the clearing removed, a CVE dropped from the catalog stays flagged' leak_kev_keep
fi
echo "negative: an empty KEV catalog trusted"
if want n-kevempty && swap_break kev-empty; then
  scn_kev
  hostile_kev empty
  expect_leak 'with the empty-catalog check removed, an empty catalog clears every flag' leak_kev_empty
fi

echo "negative: KEV guards against clearing every flag"
if want n-kevfloor && swap_break kev-floor,kev-clearall; then
  scn_kev_small
  expect_leak 'with the entry-count floor and the clear-everything guard removed, a 1-entry catalog clears all 3 flagged CVEs' leak_kev_cleared
fi
if want n-kevclear && swap_break kev-clearall; then
  scn_kev_clearall
  expect_leak 'with the clear-everything guard removed, a full-size catalog listing none of them clears all 3 flagged CVEs' leak_kev_cleared
fi
echo "negative: a malformed KEV date written over a good one"
if want n-kevdate && swap_break kev-nulldate; then
  scn_kev_baddate
  expect_leak 'with the date guard removed, a malformed dateAdded erases the stored date' leak_kev_baddate
fi
echo "negative: a request sent although it could not be counted"
if want n-acct && swap_break reserve-open; then
  scn_acct
  expect_leak 'with the reservation made optional, requests go out while the count cannot be saved' leak_acct
fi
echo "negative: the size limit applied only after the whole body"
if want n-epsslate && swap_break late-limit; then
  scn_epss_stall
  expect_leak 'with the limit applied after buffering, the over-limit EPSS body is still being waited for' leak_epss_late
fi

# A negative proof that was skipped (its broken build did not start) is not a
# pass: a full run must execute exactly the number of proofs it was written with.
printf 'negative proofs executed: %s (expected %s)\n' "$neg_ran" "$neg_expected"
if [ -n "$only" ]; then pass "partial run ($only): the negative-proof count is not checked"
elif [ "$neg_ran" -eq "$neg_expected" ]; then pass "every negative proof ran ($neg_ran of $neg_expected)"; else fail "negative proofs executed: $neg_ran, expected $neg_expected"; fi

[ "$failed" -eq 0 ]
