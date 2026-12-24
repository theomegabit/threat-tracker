#!/usr/bin/env bash
# End-to-end proof for the IOC Tracker backend (design §8.6, §10.1, §4.2): `make ioc-e2e`.
#
# Against the real Compose stack (e2e build) it proves, through the HTTP API a
# signed-in user has and the database roles web and the worker run as:
#   - a bulk paste of a defanged excerpt previews the right types and drops
#     private and reserved addresses, well-known sites and unsupported types;
#     single, bulk and imported submissions are checked again on the server;
#   - bounded input (oversize refused), strict CSV and STIX 2.1 import, a CSV and
#     a STIX round trip, formula-safe CSV, STIX valid under a pinned validator;
#   - signed-out and missing-CSRF requests are refused; audit rows carry ids,
#     types and counts and never an indicator;
#   - a feed item that mentions an active tracked indicator creates exactly one
#     feed-mention hit (older items and archived indicators create none);
#   - the re-check scheduler: an indicator that is not shared makes zero outbound
#     calls (proxy and fixture logs), a switched-off provider or tracker makes
#     none, a shared one is looked up through the proxy, a changed answer creates
#     a lookup-change hit, an unchanged one does not, archived indicators are not
#     re-checked, the provider's daily cap stops the lookups, a hostile answer is
#     stored as a category, and the proxy never sees an indicator host;
#   - web cannot write lookups or hits (beyond marking a hit seen) and the worker
#     cannot edit tracked indicators (database role checks).
#
# The only lookup provider switched on is a mock that exists only in the e2e
# build (tag e2e; the real providers have their own suite, ioc-providers-e2e):
# one GET per lookup to a fixture standing in for "the public internet"
# (mock.test, wildcard DNS on a public-range address, reached only through the
# egress proxy), so the suite needs no internet apart from pinned packages for
# the STIX validator. A real build has no mock.
#
# Isolation: one unique Compose project and one free loopback port per run; the
# suite only touches containers, networks, volumes and images of its own project
# and cleans them up on exit, abort or failure. No secret is printed: the seeded
# session token and the CSRF token stay in variables, and every log shown on a
# failure goes through redact().
#
# Time is compressed: the worker is built with the e2e tag and runs a re-check
# interval 60 times faster (one hour is a minute). A day for the provider's cap
# stays a UTC day, so a run waits out the last minutes before UTC midnight.
#
# Negative proofs: one image is built with the e2e, brokensrc and brokenext tags;
# five faults are switched on one at a time (TT_E2E_BREAK) and the matching check
# must show the forbidden behaviour each time. A full run must execute all five
# (it counts them). IOC_E2E_SKIP_NEG skips them (quick local runs only).
#
# Needs bash, Docker with Compose, Go, Python 3, curl, openssl.
set -uo pipefail
repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-ioc-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-ioc-e2e.XXXXXX") || exit 1
# shellcheck source=e2e-common.sh
. "$repo_root/scripts/e2e-common.sh"
export BUILDX_CONFIG="$scratch/buildx"
stack_up=0
neg_ran=0
neg_expected=6 # the number of expect_leak calls below; update it with the list
images=("$project:local" "$project-postgres:local" "$project-smokescreen:local" "$project-broken:local")
stix_container="$project-stix"
stix_image='python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534' # as in item-e2e
scale=60 # a re-check interval runs this many times faster

cleanup() {
  status=$?
  trap - EXIT
  last=
  if [ "$stack_up" -eq 1 ]; then
    if "${compose[@]}" down -v --remove-orphans >"$scratch/cleanup.log" 2>&1; then pass 'cleanup isolated compose project and volumes'; else fail 'cleanup isolated compose project and volumes'; fi
  fi
  docker rm -fv "$stix_container" >/dev/null 2>&1 || true
  give_back_scratch
  docker network rm "$project-probe" >/dev/null 2>&1 || true
  docker image rm "${images[@]}" >/dev/null 2>&1 || true
  leftovers_check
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

for tool in docker python3 curl openssl go; do
  command -v "$tool" >/dev/null 2>&1 || { fail "$tool is required"; exit 1; }
done
timeout 20 docker version >/dev/null 2>&1 || { fail 'the Docker daemon answers'; exit 1; }

# ── Setup ─────────────────────────────────────────────────────────────────

pub_prefix=$(pick_prefix 11) || { fail 'find a free public-range test subnet'; exit 1; }
pub_ip="$pub_prefix.10"
pass "test subnet chosen (public-range $pub_prefix.0/24)"
TT_PORT=$(free_port) || exit 1
ctl_port=$(free_port) || exit 1

cat >"$scratch/compose.ioc.yaml" <<YAML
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
    # e2e-only mock provider section or it refuses the whole file.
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
# web (uid 65532) reads the config the suite writes; the directory is open to it
# (a throwaway scratch directory; it holds no secret).
chmod 0777 "$scratch/config"
chmod 0755 "$scratch/certs"
export TT_CONFIG_DIR="$scratch/config" TT_CERTS_DIR="$scratch/certs" TT_CONFIG="$scratch/config/threattracker.yaml"
export TT_SECRETS_STORE="$scratch/secrets" TT_SECRETS_STAGE="$scratch/run-secrets"
export TT_BIND_ADDR=127.0.0.1 TT_PORT
export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="$repo_root/compose.yaml:$scratch/compose.ioc.yaml"
compose=(docker compose -p "$project" --project-directory "$repo_root" -f "$repo_root/compose.yaml" -f "$scratch/compose.ioc.yaml")
printf 'server:\n  bind_addr: 127.0.0.1\n  hostname: localhost\n  port: %s\n' "$TT_PORT" >"$TT_CONFIG"
if (umask 077 && env TT_SECRETS_PROVIDER=file "$repo_root/scripts/init.sh" >"$scratch/init.log" 2>&1); then pass 'generate isolated startup secrets'; else fail 'generate isolated startup secrets'; redact <"$scratch/init.log" | tail -n 20; exit 1; fi
chmod -R a+rwX "$scratch/config"
cp "$TT_CONFIG" "$scratch/init.yaml"
if grep -Eq '^(sources|integrations|ioc_tracker):' "$scratch/init.yaml"; then fail 'the base config must not set sources, integrations or ioc_tracker (the suite appends them)'; exit 1; fi

# The settings apply_config writes.
T_ENABLED=true T_MAX=5000 P_ENABLED=false P_CAP=1000 SRC_ON=false
apply_config() {
  {
    cat "$scratch/init.yaml"
    printf 'ioc_tracker:\n  enabled: %s\n  default_recheck: 24h\n  default_share: false\n  max_tracked: %s\n' "$T_ENABLED" "$T_MAX"
    printf '  providers:\n    mock:\n      enabled: %s\n      endpoint: http://mock.test/ioc\n      daily_cap: %s\n' "$P_ENABLED" "$P_CAP"
    if [ "$SRC_ON" = true ]; then
      printf 'sources:\n  - id: fx-ioc\n    name: "fx-ioc"\n    type: feed\n    url: http://feeds.test/ioc-feed.xml\n    enabled: true\n    interval: 1m\n    tags: [e2e]\n    trust: 3\n'
    fi
  } >"$scratch/config/.new" && chmod 0644 "$scratch/config/.new" && mv "$scratch/config/.new" "$TT_CONFIG"
}
apply_config
validate_config() { (cd "$repo_root" && go run -tags e2e ./cmd/threattracker config validate >/dev/null 2>"$scratch/validate.log"); }
if validate_config; then pass 'the starting config is valid (e2e build)'; else fail 'the starting config is valid (e2e build)'; redact <"$scratch/validate.log" | head -n 10; exit 1; fi
if (cd "$repo_root" && go run ./cmd/threattracker config validate >/dev/null 2>"$scratch/validate2.log"); then fail 'a real build refuses the mock provider section'; else pass 'a real build refuses an ioc_tracker.providers.mock section (the mock exists only in the e2e build)'; fi

stack_up=1
echo "build: image, postgres and proxy (several minutes the first time)"
if "${compose[@]}" build >"$scratch/build.log" 2>&1; then pass 'build the e2e-tagged image and the proxy'; else fail 'build the e2e-tagged image and the proxy'; redact <"$scratch/build.log" | tail -n 40; exit 1; fi
if "$repo_root/scripts/unlock.sh" >"$scratch/unlock.log" 2>&1; then pass 'start and unlock the stack'; else fail 'start and unlock the stack'; redact <"$scratch/unlock.log" | tail -n 40; "${compose[@]}" logs --no-color --tail=40 2>&1 | redact; exit 1; fi
if "${compose[@]}" up -d --no-deps fixture >"$scratch/fixture.log" 2>&1; then pass 'start the fixture (mock provider, feed and DNS on a public-range address)'; else fail 'start the fixture'; redact <"$scratch/fixture.log"; exit 1; fi

cid() { "${compose[@]}" ps -aq "$1" 2>/dev/null | head -n 1; }
all_healthy() { for s in web worker postgres egress-proxy; do [ "$(health_of "$(cid "$s")")" = healthy ] || return 1; done; }
if poll 90 all_healthy; then pass 'web, worker, egress-proxy and postgres healthy'; else fail 'web, worker, egress-proxy and postgres healthy'; "${compose[@]}" ps; "${compose[@]}" logs --no-color --tail=40 2>&1 | redact; exit 1; fi
postgres_id=$(cid postgres)
proxy_id=$(cid egress-proxy)
if poll 60 bash -c 'docker logs "$0" 2>&1 | grep -q "egress policy loaded"' "$proxy_id"; then pass 'egress-proxy loaded its first policy'; else fail 'egress-proxy loaded its first policy'; exit 1; fi
ctl() { curl -s --noproxy '*' --max-time 5 "$@"; }
if poll 30 bash -c "curl -s --noproxy '*' --max-time 3 http://127.0.0.1:$ctl_port/ctl/ping | grep -q pong"; then pass 'fixture control port answers'; else fail 'fixture control port answers'; exit 1; fi
if poll 60 bash -c 'docker logs "$0" 2>&1 | grep -q "ioc tracker started"' "$(cid worker)"; then pass 'the worker started the IOC Tracker'; else fail 'the worker started the IOC Tracker'; exit 1; fi

# ── Helpers ───────────────────────────────────────────────────────────────

# wsql SQL: the statements as the worker's database role; websql as web's.
wsql() { sql "SET ROLE tt_worker; $1"; }
websql() { sql "SET ROLE tt_web; $1"; }
fx_ioc() { ctl "http://127.0.0.1:$ctl_port/ctl/ioc-log"; }
fx_ioc_total() { fx_ioc | grep -c . || true; }
fx_ioc_for() { fx_ioc | awk -v q="$1" '$2 == q' | wc -l | tr -d ' '; }
fx_ioc_reset() { ctl "http://127.0.0.1:$ctl_port/ctl/ioc-reset" >/dev/null; }
fx_ioc_set() { ctl -G --data-urlencode "q=$1" --data-urlencode "body=$2" "http://127.0.0.1:$ctl_port/ctl/ioc-set" >/dev/null; }
fx_ioc_delay() { ctl -G --data-urlencode "q=$1" --data-urlencode "ms=$2" "http://127.0.0.1:$ctl_port/ctl/ioc-delay" >/dev/null; }
fx_feed_add() { ctl -G --data-urlencode "title=$1" --data-urlencode "text=$2" "http://127.0.0.1:$ctl_port/ctl/ioc-feed-add" >/dev/null; }
# sql_ge QUERY N: the query's one number is at least N (for poll).
sql_ge() { [ "$(sql "$1")" -ge "$2" ] 2>/dev/null; }
# fx_ioc_ge N / fx_ioc_for_ge VALUE N: the mock provider's request log (for poll).
fx_ioc_ge() { [ "$(fx_ioc_total)" -ge "$1" ]; }
fx_ioc_for_ge() { [ "$(fx_ioc_for "$1")" -ge "$2" ]; }
# proxy_seen PATTERN: how many lines of the egress proxy's log mention it.
proxy_seen() { docker logs "$proxy_id" 2>&1 | grep -c -- "$1" || true; }
indicators="$scratch/indicators.txt" # every value the suite submitted, for the audit check
accepted="$scratch/accepted.txt"     # the ones that were accepted, for the proxy check
: >"$indicators"
: >"$accepted"

# An authenticated session for curl. The sign-in flows have their own suite
# (auth-e2e): a signed-in user and session are seeded straight into the database.
TT_UI_SESSION=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
sql "INSERT INTO tt.users (username, auth_mode) VALUES ('e2e', 'passkey-only');
INSERT INTO tt.webauthn_credentials (user_id, credential_id, public_key) SELECT id, '\\x0102030405', '\\x00' FROM tt.users WHERE username='e2e';
INSERT INTO tt.sessions (id_hash, user_id, expires_at, reauth_at) SELECT sha256(convert_to('$TT_UI_SESSION', 'UTF8')), id, now() + interval '3 hours', now() FROM tt.users WHERE username='e2e'" >/dev/null
# web decided at start-up that no account exists (first-run setup); restart it (and
# unlock again, a restarted web is locked) so it sees the seeded account.
if ! { "${compose[@]}" restart web && "$repo_root/scripts/unlock.sh"; } >"$scratch/restart.log" 2>&1; then fail 'restart web to see the seeded account'; redact <"$scratch/restart.log" | tail -n 20; exit 1; fi
poll 60 all_healthy || { fail 'web healthy after the restart'; exit 1; }
base_url="https://localhost:$TT_PORT"
jar() { printf '__Host-tt_session=%s' "$TT_UI_SESSION"; }
csrf_token() { curl -sk --noproxy '*' --max-time 10 -H "Cookie: $(jar)" "$base_url/api/session" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("csrf","") if d.get("authenticated") else "")'; }
check_session() { [ -n "$(csrf_token)" ]; }
if check_session; then pass 'a seeded signed-in session is accepted by web'; else fail 'a seeded signed-in session is accepted by web'; exit 1; fi
CSRF=$(csrf_token)
# req METHOD PATH [JSON]: the status goes to $code, the answer to $scratch/resp.json.
req() {
  code=$(curl -sk --noproxy '*' --max-time 20 -o "$scratch/resp.json" -w '%{http_code}' -X "$1" -H "Cookie: $(jar)" -H "X-TT-CSRF: $CSRF" -H 'Content-Type: application/json' ${3:+--data "$3"} "$base_url/api/$2")
}
req_nocsrf() { code=$(curl -sk --noproxy '*' --max-time 20 -o "$scratch/resp.json" -w '%{http_code}' -X "$1" -H "Cookie: $(jar)" -H 'Content-Type: application/json' ${3:+--data "$3"} "$base_url/api/$2"); }
req_anon() { code=$(curl -sk --noproxy '*' --max-time 20 -o "$scratch/resp.json" -w '%{http_code}' -X "$1" -H 'Content-Type: application/json' ${3:+--data "$3"} "$base_url/api/$2"); }
# req_raw METHOD PATH FILE: the body comes from a file (large bodies).
req_raw() { code=$(curl -sk --noproxy '*' --max-time 30 -o "$scratch/resp.json" -w '%{http_code}' -X "$1" -H "Cookie: $(jar)" -H "X-TT-CSRF: $CSRF" -H 'Content-Type: application/json' --data-binary "@$3" "$base_url/api/$2"); }
# pj EXPR: a Python expression over the last answer, as d.
pj() { python3 -c 'import json,sys
d = json.load(open(sys.argv[1]))
print(eval(sys.argv[2]))' "$scratch/resp.json" "$1"; }
# jq-free body helpers.
jstr() { python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$1"; }
body_text() { python3 -c 'import json,sys; print(json.dumps({"text": sys.stdin.read()}))'; }
body_import() { python3 -c 'import json,sys; print(json.dumps({"format": sys.argv[1], "data": sys.stdin.read(), **json.loads(sys.argv[2])}))' "$1" "${2:-"{}"}"; }
settle() { sleep 5; } # web and the worker have read the file as it is now (the watcher polls every 2 s)
tracked_count() { sql 'SELECT count(*) FROM tt.tracked_iocs'; }
ioc_id() { sql "SELECT id FROM tt.tracked_iocs WHERE value_norm = '$1'"; }
hits_of() { sql "SELECT count(*) FROM tt.ioc_hits WHERE tracked_ioc_id = $1 AND kind = '$2'"; }
lookups_of() { sql "SELECT count(*) FROM tt.ioc_lookups WHERE tracked_ioc_id = $1"; }
state_calls() { sql "SELECT coalesce((SELECT calls_today FROM tt.integration_state WHERE integration_id = 'ioc:mock'), 0)"; }
# track VALUE SHARE [EXTRA-JSON-MEMBERS]: submit one value; the id goes to $iid.
track() {
  printf '%s\n' "$1" >>"$indicators"
  printf '%s\n' "$1" >>"$accepted"
  req POST ioc-tracker/iocs "{\"value\":$(jstr "$1"),\"share\":$2${3:+,$3}}"
  iid=$(pj 'd["ioc"]["id"]' 2>/dev/null)
}
reset_state() {
  sql 'TRUNCATE tt.tracked_iocs, tt.items, tt.iocs, tt.integration_state, tt.source_state, tt.source_runs CASCADE' >/dev/null
  fx_ioc_reset
}
# Wait out the last two minutes before UTC midnight: the cap counts UTC days.
avoid_midnight() {
  local left
  left=$((86400 - $(date -u +%s) % 86400))
  if [ "$left" -lt 150 ]; then echo "waiting $((left + 5)) s for UTC midnight to pass"; sleep $((left + 5)); fi
}

# ── Scenario: refusals and bounds ─────────────────────────────────────────
chk_anon() {
  req_anon GET ioc-tracker/iocs; a=$code
  req_anon POST ioc-tracker/preview '{"text":"x"}'; b=$code
  req_anon POST ioc-tracker/iocs '{"value":"quiet-host.net"}'; c=$code
  req_anon GET ioc-tracker/hits; d=$code
  req_anon GET ioc-tracker/export.csv; e=$code
  last="signed-out list/preview/submit/hits/export: $a $b $c $d $e"
  [ "$a" = 401 ] && [ "$d" = 401 ] && [ "$e" = 401 ] && { [ "$b" = 401 ] || [ "$b" = 403 ]; } && { [ "$c" = 401 ] || [ "$c" = 403 ]; } && [ "$(tracked_count)" = 0 ]
}
check 'signed-out requests are refused and save nothing' chk_anon
chk_csrf() {
  local codes="" bad=""
  track quiet-host.net false >/dev/null 2>&1 || true
  local keep=$iid
  req_nocsrf POST ioc-tracker/iocs '{"value":"csrf-host.net"}'; codes="$codes submit:$code"; [ "$code" = 403 ] || bad=1
  req_nocsrf POST ioc-tracker/iocs/bulk '{"rows":[{"type":"domain","value":"csrf-host.net"}]}'; codes="$codes bulk:$code"; [ "$code" = 403 ] || bad=1
  req_nocsrf PATCH "ioc-tracker/iocs/$keep" '{"notes":"x"}'; codes="$codes patch:$code"; [ "$code" = 403 ] || bad=1
  req_nocsrf DELETE "ioc-tracker/iocs/$keep" '{}'; codes="$codes delete:$code"; [ "$code" = 403 ] || bad=1
  req_nocsrf POST ioc-tracker/iocs/bulk-action "{\"ids\":[$keep],\"action\":\"archive\"}"; codes="$codes action:$code"; [ "$code" = 403 ] || bad=1
  req_nocsrf POST ioc-tracker/import '{"format":"csv","data":"value\nx.net"}'; codes="$codes import:$code"; [ "$code" = 403 ] || bad=1
  req_nocsrf POST ioc-tracker/hits/seen '{"all":true}'; codes="$codes seen:$code"; [ "$code" = 403 ] || bad=1
  last="without the CSRF header:$codes; tracked: $(tracked_count); status of the kept one: $(sql "SELECT status || '/' || coalesce(notes, '-') FROM tt.tracked_iocs WHERE id = $keep")"
  [ -z "$bad" ] && [ "$(tracked_count)" = 1 ] && [ "$(sql "SELECT status || '/' || coalesce(notes, '-') FROM tt.tracked_iocs WHERE id = $keep")" = 'active/-' ]
}
check 'a write without the CSRF header is refused (403) for every endpoint and changes nothing' chk_csrf
sql 'TRUNCATE tt.tracked_iocs CASCADE' >/dev/null

chk_oversize() {
  python3 -c 'print("a" * 60000)' | body_text >"$scratch/big1.json"
  req_raw POST ioc-tracker/preview "$scratch/big1.json"; a=$code
  python3 -c 'print("a" * 70000)' | body_text >"$scratch/big2.json"
  req_raw POST ioc-tracker/preview "$scratch/big2.json"; b=$code
  python3 -c 'print("value\n" + "x" * 58000)' | body_import csv >"$scratch/big3.json"
  req_raw POST ioc-tracker/import "$scratch/big3.json"; c=$code
  python3 -c 'import json; print(json.dumps({"rows": [{"type": "domain", "value": "a%d.net" % i} for i in range(201)]}))' >"$scratch/big4.json"
  req_raw POST ioc-tracker/iocs/bulk "$scratch/big4.json"; d=$code
  last="60 KB paste: $a; 70 KB request: $b; 58 KB import: $c; 201 rows: $d; tracked: $(tracked_count)"
  [ "$a" = 413 ] && [ "$b" = 400 ] && [ "$c" = 413 ] && [ "$d" = 400 ] && [ "$(tracked_count)" = 0 ]
}
check 'oversize input is refused: a paste over 48 KiB (413), a request over 64 KiB (400), an import over 56 KiB (413), more than 200 rows (400)' chk_oversize
chk_bad_meta() {
  local bad="" b
  for b in '"tags":["a","b","c","d","e","f","g","h","i","j","k","l","m","n","o","p","q","r","s","t","u"]' '"tags":["x|y"]' \
    '"recheck_interval":"30m"' '"recheck_interval":"31d"' '"recheck_interval":"soon"' '"status":"gone"' '"nope":1' '"share":"yes"'; do
    req POST ioc-tracker/iocs "{\"value\":\"meta-host.net\",$b}"
    [ "$code" = 400 ] || bad="$bad [$b -> $code]"
  done
  req POST ioc-tracker/iocs "{\"value\":\"meta-host.net\",\"notes\":$(jstr "$(python3 -c 'print("n" * 4001)')")}"; [ "$code" = 400 ] || bad="$bad [long notes -> $code]"
  req POST ioc-tracker/iocs '{"value":""}'; [ "$code" = 422 ] || bad="$bad [empty -> $code]"
  req POST ioc-tracker/iocs '{"value":"meta-host.net","type":"filename"}'; [ "$code" = 422 ] || bad="$bad [unsupported type -> $code]"
  last="unexpected:$bad; tracked: $(tracked_count)"
  [ -z "$bad" ] && [ "$(tracked_count)" = 0 ]
}
check 'out-of-bounds tags, intervals (1h to 30d), notes, statuses, unknown fields, empty values and unsupported types are refused' chk_bad_meta

# ── Scenario: bulk paste preview ──────────────────────────────────────────
excerpt='Incident notes. The loader fetched hxxps://dropper-host[.]net/stage2.bin and then beaconed to 45[.]9[.]148[.]10 and c2-gateway[.]org.
Phish sender: analyst[@]phish-mail[.]com. Sample sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 and md5 d41d8cd98f00b204e9800998ecf8427e.
Tracked network AS13335 and wallet 1BoatSLRHtKNngkdXEeobR76b53LETtpyT. Also 2a0b:f4c2::1 seen.
Internal noise: 192.168.1.20 10.0.0.5 127.0.0.1 169.254.169.254 hxxp://192[.]168[.]0[.]9/x and 100.64.0.9. Reference https://www.microsoft.com/security. Dropped file C:\Windows\Temp\evil.exe was seen.'
audit_before=$(sql "SELECT count(*) FROM tt.audit_log WHERE action LIKE 'ioc.%'")
printf '%s' "$excerpt" | body_text >"$scratch/excerpt.json"
req_raw POST ioc-tracker/preview "$scratch/excerpt.json"
preview_code=$code
cp "$scratch/resp.json" "$scratch/preview.json"
chk_preview_types() {
  last=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(sorted((r["type"], r["value"]) for r in d["rows"]))' "$scratch/preview.json")
  python3 - "$scratch/preview.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
want = {
    ("url", "https://dropper-host.net/stage2.bin"), ("domain", "dropper-host.net"), ("domain", "c2-gateway.org"),
    ("domain", "phish-mail.com"), ("email", "analyst@phish-mail.com"), ("ipv4", "45.9.148.10"), ("ipv6", "2a0b:f4c2::1"),
    ("sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"), ("md5", "d41d8cd98f00b204e9800998ecf8427e"),
    ("asn", "AS13335"), ("btc", "1BoatSLRHtKNngkdXEeobR76b53LETtpyT"),
}
got = {(r["type"], r["value"]) for r in d["rows"]}
sys.exit(0 if got == want and len(d["rows"]) == len(want) else 1)
PY
}
check 'bulk paste of a defanged excerpt previews exactly the right indicators and types (URL, domains, email, IPv4, IPv6, SHA-256, MD5, ASN, wallet)' chk_preview_types
chk_preview_drops() {
  local d
  d=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(" ".join(r["value"] for r in d["rows"]), d["unsupported"], d["truncated"])' "$scratch/preview.json")
  last="preview: $d"
  [ "$preview_code" = 200 ] && ! grep -Eq '192\.168|10\.0\.0\.5|127\.0\.0\.1|169\.254|100\.64|microsoft|evil\.exe' <<<"$d" && [ "$(pj 'd["unsupported"]' 2>/dev/null || true)" != "" ] \
    && [ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["unsupported"])' "$scratch/preview.json")" -ge 1 ]
}
check 'the preview drops private, loopback, link-local and CGNAT addresses (also as a URL host), a well-known site and unsupported types (counted)' chk_preview_drops
chk_preview_display() {
  last=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print([r["display"] for r in d["rows"]][:4])' "$scratch/preview.json")
  python3 - "$scratch/preview.json" <<'PY'
import json, sys
rows = {r["value"]: r for r in json.load(open(sys.argv[1]))["rows"]}
ok = rows["dropper-host.net"]["display"] == "dropper-host[.]net" and rows["https://dropper-host.net/stage2.bin"]["display"] == "hxxps://dropper-host[.]net/stage2[.]bin" \
    and rows["45.9.148.10"]["display"] == "45[.]9[.]148[.]10" and rows["analyst@phish-mail.com"]["display"] == "analyst[@]phish-mail[.]com"
sys.exit(0 if ok else 1)
PY
}
check 'preview rows carry the defanged display form' chk_preview_display
chk_preview_saves_nothing() { last="tracked: $(tracked_count); audit rows: $(sql "SELECT count(*) FROM tt.audit_log WHERE action LIKE 'ioc.%'") (before: $audit_before)"; [ "$(tracked_count)" = 0 ] && [ "$(sql "SELECT count(*) FROM tt.audit_log WHERE action LIKE 'ioc.%'")" = "$audit_before" ]; }
check 'a preview saves nothing' chk_preview_saves_nothing
printf '%s\n' dropper-host.net c2-gateway.org phish-mail.com 45.9.148.10 analyst@phish-mail.com | tee -a "$accepted" >>"$indicators"

# ── Scenario: single submission, detection and the private/reserved filter ─
scn_single() {
  single_ok=""
  local v t want
  while IFS='|' read -r v want; do
    track "$v" false
    t=$(pj 'd["ioc"]["type"]' 2>/dev/null)
    single_ok="$single_ok $want=$t"
  done <<'EOF'
hxxps://url-host[.]net/a/b|url
c2-single[.]org|domain
45.9.148.20|ipv4
2a0b:f4c2::2|ipv6
single[@]mail-host[.]com|email
d41d8cd98f00b204e9800998ecf8427f|md5
da39a3ee5e6b4b0d3255bfef95601890afd80709|sha1
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b856|sha256
cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e|sha512
AS15169|asn
1BoatSLRHtKNngkdXEeobR76b53LETtpyT|btc
EOF
}
scn_single
chk_single() {
  last="detected:$single_ok; tracked: $(tracked_count)"
  python3 - "$single_ok" <<'PY'
import sys
pairs = [p.split("=") for p in sys.argv[1].split()]
sys.exit(0 if len(pairs) == 11 and all(a == b for a, b in pairs) else 1)
PY
}
check 'single values are detected as the right type, defanged input included (URL, domain, IPv4, IPv6, email, MD5, SHA-1, SHA-256, SHA-512, ASN, wallet)' chk_single
chk_single_private() {
  local bad="" v
  for v in 10.0.0.1 192.168.1.1 172.16.0.9 127.0.0.1 169.254.169.254 100.64.0.1 224.0.0.1 0.0.0.0 198.51.100.4 203.0.113.9 fe80::1 2001:db8::1 'http://192.168.0.9/x' 'http://127.0.0.1:8080/' 'http://[::1]/x' microsoft.com AS64512; do
    printf '%s\n' "$v" >>"$indicators"
    req POST ioc-tracker/iocs "{\"value\":$(jstr "$v")}"
    [ "$code" = 422 ] || bad="$bad [$v -> $code]"
  done
  req POST ioc-tracker/iocs/bulk '{"rows":[{"type":"ipv4","value":"10.0.0.5"},{"type":"domain","value":"analyst@phish-mail.com"},{"type":"url","value":"http://192.168.0.9/x"},{"type":"domain","value":"two words.net"}]}'
  local bulk_rej bulk_added
  bulk_rej=$(pj 'len(d["rejected"])') bulk_added=$(pj 'd["added"]')
  last="unexpected:$bad; forged bulk rows rejected: $bulk_rej, added: $bulk_added; tracked: $(tracked_count)"
  [ -z "$bad" ] && [ "$bulk_rej" = 4 ] && [ "$bulk_added" = 0 ] && [ "$(tracked_count)" = 11 ]
}
check 'private, loopback, link-local, CGNAT, multicast, documentation and reserved values, a well-known site and a reserved ASN are refused (422); forged bulk rows are rejected again on the server' chk_single_private
chk_whole_value() {
  local bad="" before v
  before=$(tracked_count)
  for v in "https://dropper-host.net/a'b" '45.9.148.60;AS13335' 'whole-host.net)' 'https://user@whole-host.net/x' 'https://whole-host.net/x#frag'; do
    printf '%s\n' "$v" >>"$indicators"
    req POST ioc-tracker/iocs "{\"value\":$(jstr "$v")}"; [ "$code" = 422 ] || bad="$bad [detected $v -> $code]"
  done
  req POST ioc-tracker/iocs "{\"type\":\"url\",\"value\":$(jstr "https://dropper-host.net/a'b")}"; [ "$code" = 422 ] || bad="$bad [typed url -> $code]"
  req POST ioc-tracker/iocs '{"type":"ipv4","value":"45.9.148.60;AS13335"}'; [ "$code" = 422 ] || bad="$bad [typed ipv4 -> $code]"
  req POST ioc-tracker/iocs '{"type":"domain","value":"whole-host.net)"}'; [ "$code" = 422 ] || bad="$bad [typed domain -> $code]"
  last="unexpected:$bad; tracked before $before, after $(tracked_count)"
  [ -z "$bad" ] && [ "$(tracked_count)" = "$before" ]
}
check 'a single value must be one indicator exactly: a URL cut short at an apostrophe, an address followed by an ASN, trailing punctuation, user info or a fragment are refused (422), detected or typed, never stored shortened' chk_whole_value
chk_single_defaults() {
  local v
  v=$(ioc_id c2-single.org)
  req GET "ioc-tracker/iocs/$v"
  last="share: $(pj 'd["ioc"]["share"]'); interval: $(pj 'd["ioc"]["recheck_interval"]'); status: $(pj 'd["ioc"]["status"]'); value: $(pj 'd["ioc"]["value"]'); display: $(pj 'd["ioc"]["display"]')"
  [ "$(pj 'd["ioc"]["share"]')" = False ] && [ "$(pj 'd["ioc"]["recheck_interval"]')" = 1d ] && [ "$(pj 'd["ioc"]["status"]')" = active ] \
    && [ "$(pj 'd["ioc"]["display"]')" = 'c2-single[.]org' ] && [ "$(pj 'd["ioc"]["value"]')" = c2-single.org ]
}
check 'defaults: share off (ioc_tracker.default_share), re-check daily (24h shows as 1d), active; the detail carries the raw value beside the defanged display' chk_single_defaults
chk_single_again() {
  req POST ioc-tracker/iocs '{"value":"c2-single[.]org"}'
  last="status $code $(pj 'd["status"]')"
  [ "$code" = 200 ] && [ "$(pj 'd["status"]')" = exists ] && [ "$(tracked_count)" = 11 ]
}
check 'submitting an indicator that is tracked already answers "exists" and adds nothing' chk_single_again
chk_list_defanged() {
  req GET 'ioc-tracker/iocs?limit=200'
  last="status $code; a row: $(pj 'd["iocs"][0]')"
  [ "$code" = 200 ] && python3 - "$scratch/resp.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
rows = d["iocs"]
ok = d["total"] == 11 and all("value" not in r and r["display"] for r in rows)
by = {r["type"]: r["display"] for r in rows}
ok = ok and by["domain"].count("[.]") >= 1 and by["ipv4"] == "45[.]9[.]148[.]20" and by["url"].startswith("hxxps://")
sys.exit(0 if ok else 1)
PY
}
check 'the list returns values defanged only (no raw value field)' chk_list_defanged
chk_interval_share() {
  track fast-host.net true '"recheck_interval":"1h","tags":["t1","t2"],"notes":"first","case_name":"CASE-1"'
  local id=$iid
  track slow-host.net false '"recheck_interval":"30d"'
  last="fast: $(sql "SELECT share, extract(epoch FROM recheck_interval)::int, tags, case_name FROM tt.tracked_iocs WHERE id = $id"); slow: $(sql "SELECT extract(epoch FROM recheck_interval)::int FROM tt.tracked_iocs WHERE value_norm = 'slow-host.net'")"
  [ "$(sql "SELECT share || '/' || extract(epoch FROM recheck_interval)::int || '/' || tags::text || '/' || case_name FROM tt.tracked_iocs WHERE id = $id")" = 'true/3600/{t1,t2}/CASE-1' ] \
    && [ "$(sql "SELECT extract(epoch FROM recheck_interval)::int FROM tt.tracked_iocs WHERE value_norm = 'slow-host.net'")" = 2592000 ]
}
check 'a submission sets tags, notes, case name, share and an interval from 1h to 30d' chk_interval_share

# ── Scenario: bulk save from the preview ──────────────────────────────────
sql 'TRUNCATE tt.tracked_iocs CASCADE' >/dev/null
chk_bulk_save() {
  python3 - "$scratch/preview.json" >"$scratch/bulk.json" <<'PY'
import json, sys
rows = json.load(open(sys.argv[1]))["rows"]
print(json.dumps({"rows": [{"type": r["type"], "value": r["value"]} for r in rows], "tags": ["incident-1", "loader"], "case_name": "CASE-42", "notes": "from the excerpt"}))
PY
  req_raw POST ioc-tracker/iocs/bulk "$scratch/bulk.json"
  local first=$code
  req_raw POST ioc-tracker/iocs/bulk "$scratch/bulk.json"
  last="first: $first added $(sql "SELECT count(*) FROM tt.tracked_iocs"); again: $code, added $(pj 'd["added"]'), existing $(pj 'd["existing"]')"
  [ "$first" = 200 ] && [ "$(tracked_count)" = 11 ] && [ "$code" = 200 ] && [ "$(pj 'd["added"]')" = 0 ] && [ "$(pj 'd["existing"]')" = 11 ] \
    && [ "$(sql "SELECT count(*) FROM tt.tracked_iocs WHERE tags = '{incident-1,loader}' AND case_name = 'CASE-42' AND notes = 'from the excerpt' AND NOT share")" = 11 ]
}
check 'saving the chosen preview rows tracks all 11 with their tags, case and notes (share off); saving again adds none' chk_bulk_save
chk_preview_tracked() {
  req_raw POST ioc-tracker/preview "$scratch/excerpt.json"
  last="tracked flags: $(pj '[r["tracked"] for r in d["rows"]]')"
  [ "$(pj 'all(r["tracked"] for r in d["rows"])')" = True ]
}
check 'a preview marks the indicators that are tracked already' chk_preview_tracked

# ── Scenario: list, filter, sort, page, detail, edit, delete ──────────────
chk_list() {
  local bad=""
  req GET 'ioc-tracker/iocs?type=domain'; [ "$(pj 'sorted({r["type"] for r in d["iocs"]})')" = "['domain']" ] && [ "$(pj 'd["total"]')" = 3 ] || bad="$bad [type]"
  req GET 'ioc-tracker/iocs?q=c2-gateway'; [ "$(pj 'd["total"]')" = 1 ] || bad="$bad [q]"
  req GET 'ioc-tracker/iocs?tag=loader'; [ "$(pj 'd["total"]')" = 11 ] || bad="$bad [tag]"
  req GET 'ioc-tracker/iocs?case=CASE-42'; [ "$(pj 'd["total"]')" = 11 ] || bad="$bad [case]"
  req GET 'ioc-tracker/iocs?share=true'; [ "$(pj 'd["total"]')" = 0 ] || bad="$bad [share]"
  req GET 'ioc-tracker/iocs?tag=loader&limit=5&offset=100'; [ "$(pj 'len(d["iocs"])')" = 0 ] && [ "$(pj 'd["total"]')" = 11 ] || bad="$bad [past the end: $(pj 'd["total"]')]"
  req GET 'ioc-tracker/iocs?sort=type&order=asc&limit=4&offset=0'; local p1; p1=$(pj '[r["id"] for r in d["iocs"]]')
  req GET 'ioc-tracker/iocs?sort=type&order=asc&limit=4&offset=4'; local p2; p2=$(pj '[r["id"] for r in d["iocs"]]')
  [ "$(pj 'd["total"]')" = 11 ] && [ "$p1" != "$p2" ] && [ "$(python3 -c "import sys; print(len(set($p1) | set($p2)))")" = 8 ] || bad="$bad [paging]"
  req GET 'ioc-tracker/iocs?sort=type&order=asc&limit=200'; [ "$(pj '[r["type"] for r in d["iocs"]] == sorted(r["type"] for r in d["iocs"])')" = True ] || bad="$bad [sort]"
  req GET 'ioc-tracker/iocs?sort=nope'; [ "$code" = 400 ] || bad="$bad [badsort $code]"
  req GET 'ioc-tracker/iocs?limit=500'; [ "$code" = 400 ] || bad="$bad [badlimit $code]"
  req GET 'ioc-tracker/iocs?type=filename'; [ "$code" = 400 ] || bad="$bad [badtype $code]"
  last="unexpected:$bad"
  [ -z "$bad" ]
}
check 'list: filter by type, text, tag, case and share, sort, page (limit and offset; a page past the end still reports the total), and refuse an unknown sort, type or an oversize page' chk_list
chk_detail_edit_delete() {
  local bad="" id
  id=$(ioc_id dropper-host.net)
  req GET "ioc-tracker/iocs/$id"
  [ "$code" = 200 ] && [ "$(pj 'd["ioc"]["value"]')" = dropper-host.net ] && [ "$(pj 'len(d["lookups"]) + len(d["hits"]) + len(d["feed_items"])')" = 0 ] || bad="$bad [detail]"
  req PATCH "ioc-tracker/iocs/$id" '{"tags":["a","b"],"notes":"=HYPERLINK(\"http://x\")","case_name":"C-1","recheck_interval":"3d","share":true}'
  [ "$code" = 200 ] && [ "$(pj 'd["ioc"]["recheck_interval"]')" = 3d ] && [ "$(pj 'd["ioc"]["share"]')" = True ] || bad="$bad [patch $code]"
  req PATCH "ioc-tracker/iocs/$id" '{"share":false,"notes":""}'
  [ "$(sql "SELECT share || '/' || coalesce(notes, 'NULL') || '/' || array_to_string(tags, ',') FROM tt.tracked_iocs WHERE id = $id")" = 'false/NULL/a,b' ] || bad="$bad [clear notes]"
  req PATCH "ioc-tracker/iocs/$id" '{}'; [ "$code" = 400 ] || bad="$bad [empty patch $code]"
  req PATCH "ioc-tracker/iocs/$id" '{"value":"other.net"}'; [ "$code" = 400 ] || bad="$bad [patch value $code]"
  req PATCH "ioc-tracker/iocs/999999" '{"notes":"x"}'; [ "$code" = 404 ] || bad="$bad [patch missing $code]"
  req GET "ioc-tracker/iocs/999999"; [ "$code" = 404 ] || bad="$bad [get missing $code]"
  req PATCH "ioc-tracker/iocs/$id" '{"status":"archived"}'
  req GET 'ioc-tracker/iocs'; [ "$(pj 'd["total"]')" = 10 ] || bad="$bad [archived hidden by default]"
  req GET 'ioc-tracker/iocs?status=archived'; [ "$(pj 'd["total"]')" = 1 ] || bad="$bad [archived list]"
  req GET 'ioc-tracker/iocs?status=all'; [ "$(pj 'd["total"]')" = 11 ] || bad="$bad [all]"
  req PATCH "ioc-tracker/iocs/$id" '{"status":"active"}'
  req DELETE "ioc-tracker/iocs/$id" '{}'; [ "$code" = 200 ] && [ "$(tracked_count)" = 10 ] || bad="$bad [delete $code]"
  req DELETE "ioc-tracker/iocs/$id" '{}'; [ "$code" = 404 ] || bad="$bad [delete again $code]"
  last="unexpected:$bad"
  [ -z "$bad" ]
}
check 'detail, edit (tags, notes, case, interval, share, status), clearing a note, archive and unarchive, delete and the refusals (empty edit, an edit of the value, a missing id) behave' chk_detail_edit_delete
chk_bulk_action() {
  local ids bad=""
  ids=$(sql "SELECT string_agg(id::text, ',' ORDER BY id) FROM tt.tracked_iocs WHERE type IN ('domain', 'ipv4')")
  req POST ioc-tracker/iocs/bulk-action "{\"ids\":[$ids],\"action\":\"archive\"}"
  [ "$code" = 200 ] && [ "$(sql "SELECT count(*) FROM tt.tracked_iocs WHERE status = 'archived'")" = "$(pj 'd["changed"]')" ] || bad="$bad [archive]"
  req POST ioc-tracker/iocs/bulk-action "{\"ids\":[$ids],\"action\":\"unarchive\"}"
  [ "$(sql "SELECT count(*) FROM tt.tracked_iocs WHERE status = 'archived'")" = 0 ] || bad="$bad [unarchive]"
  req POST ioc-tracker/iocs/bulk-action "{\"ids\":[$ids],\"action\":\"recheck\"}"
  local queued not_shared
  queued=$(pj 'd["queued"]'); not_shared=$(pj 'd["not_shared"]')
  [ "$queued" = 0 ] && [ "$not_shared" -ge 1 ] && [ "$(sql "SELECT count(*) FROM tt.tracked_iocs WHERE recheck_requested_at IS NOT NULL")" = 0 ] || bad="$bad [recheck not shared: $queued/$not_shared]"
  req POST ioc-tracker/iocs/bulk-action "{\"ids\":[$ids],\"action\":\"explode\"}"; [ "$code" = 400 ] || bad="$bad [action $code]"
  req POST ioc-tracker/iocs/bulk-action '{"ids":[],"action":"archive"}'; [ "$code" = 400 ] || bad="$bad [no ids $code]"
  last="unexpected:$bad (queued $queued, not shared $not_shared)"
  [ -z "$bad" ]
}
check 'bulk archive and unarchive work; a bulk re-check queues only active shared indicators and says how many were not shared' chk_bulk_action

# ── Scenario: export and import, formula safety, strict parsing, round trips
sql 'TRUNCATE tt.tracked_iocs CASCADE' >/dev/null
seed_roundtrip() {
  track rt-host.net false '"tags":["alpha","beta"],"notes":"=1+1 danger","case_name":"@CASE","recheck_interval":"3d"'
  track 'https://rt-url.net/p?x=1' false '"tags":["gamma"],"recheck_interval":"2h","status":"archived"'
  track 45.9.148.30 false '"notes":"plain","recheck_interval":"12h"'
  track 2a0b:f4c2::30 false '"notes":"'"'"'=2+2 quoted"'
  track rt@mail-host.com false '"tags":["'"'"'quoted","mail"]'
  track d41d8cd98f00b204e9800998ecf84300 false
  track da39a3ee5e6b4b0d3255bfef95601800 false
  track AS13335 false '"case_name":"asn-case"'
  track 1BoatSLRHtKNngkdXEeobR76b53LETtpyT false '"tags":["wallet"]'
}
seed_roundtrip
snapshot() { sql "SELECT type, value_norm, array_to_string(tags, ','), coalesce(notes, ''), coalesce(case_name, ''), extract(epoch FROM recheck_interval)::int, status FROM tt.tracked_iocs $1 ORDER BY type, value_norm"; }
snap_all=$(snapshot "")
snap_stix=$(snapshot "WHERE type NOT IN ('btc', 'eth', 'xmr')")
curl -sk --noproxy '*' -H "Cookie: $(jar)" -o "$scratch/export.csv" -D "$scratch/export.csv.h" "$base_url/api/ioc-tracker/export.csv?status=all"
curl -sk --noproxy '*' -H "Cookie: $(jar)" -o "$scratch/export.stix.json" -D "$scratch/export.stix.h" "$base_url/api/ioc-tracker/export.stix.json?status=all"
chk_csv_safe() {
  python3 - "$scratch/export.csv" <<'PY'
import csv, sys
rows = list(csv.DictReader(open(sys.argv[1], newline="")))
assert len(rows) == 9, len(rows)
by = {r["value"]: r for r in rows}
r = by["rt-host.net"]
# formula-looking cells get a leading apostrophe; the defanged column is there
ok = r["notes"] == "'=1+1 danger" and r["case_name"] == "'@CASE" and r["value_defanged"] == "rt-host[.]net" and r["tags"] == "alpha|beta"
# a note that already starts with an apostrophe gets a second one, so the import gives it back as it was
ok = ok and by["2a0b:f4c2::30"]["notes"] == "''=2+2 quoted"
for row in rows:
    for k, v in row.items():
        if k in ("notes", "case_name", "value", "value_defanged", "tags") and v and v[0] in "=+-@\t\r":
            ok = False
sys.exit(0 if ok else 1)
PY
}
check 'CSV export is formula-safe (a note starting with =, a case starting with @ get a leading apostrophe; one starting with an apostrophe gets another) and carries raw and defanged values' chk_csv_safe
chk_csv_headers() { grep -qi 'content-type: text/csv' "$scratch/export.csv.h" && grep -qi 'content-disposition: attachment' "$scratch/export.csv.h"; }
check 'the CSV export is served as an attachment of type text/csv' chk_csv_headers
chk_stix_shape() {
  python3 - "$scratch/export.stix.json" <<'PY'
import json, re, sys
d = json.load(open(sys.argv[1]))
objs = d["objects"]
pat = re.compile(r"^\[(ipv4-addr:value|ipv6-addr:value|domain-name:value|url:value|email-addr:value|file:hashes\.(?:MD5|'SHA-1'|'SHA-256'|'SHA-512')|autonomous-system:number) = ('(?:[^'\\]|\\.)*'|\d+)\]$")
ok = d["type"] == "bundle" and len(objs) == 8 and all(o["type"] == "indicator" and o["spec_version"] == "2.1" and pat.match(o["pattern"]) for o in objs)
ok = ok and not any("rt-host[.]net" in o["pattern"] or "hxxp" in o["pattern"] for o in objs)
ok = ok and not any("btc" in o["name"] for o in objs)
by = {o["name"]: o for o in objs}
ok = ok and by["domain: rt-host.net"]["labels"] == ["alpha", "beta"] and by["domain: rt-host.net"]["description"] == "=1+1 danger"
sys.exit(0 if ok else 1)
PY
}
check 'STIX export: a bundle of 8 indicators (the wallet is CSV-only) with strict patterns of the real, refanged values, labels and description' chk_stix_shape
stix_py='
import glob, os, sys
from stix2validator import ValidationOptions, validate_file
opts = ValidationOptions(version="2.1")
for path in sorted(glob.glob("/data/*.stix.json")):
    r = validate_file(path, opts)
    print(("OK " if r.is_valid else "BAD ") + os.path.relpath(path, "/data"))
    if not r.is_valid:
        for e in r.errors[:5]:
            print("     " + str(e)[:200])
'
mkdir -p "$scratch/out" && cp "$scratch/export.stix.json" "$scratch/out/tracked.stix.json"
if docker run --rm --name "$stix_container" -v "$scratch/out:/data:ro" -v "$repo_root/scripts/item-stix-requirements.txt:/req.txt:ro" "$stix_image" \
  sh -c 'pip install -q --no-cache-dir --root-user-action=ignore --disable-pip-version-check -r /req.txt >/dev/null 2>&1 && python -I -c "$0"' "$stix_py" >"$scratch/stix.log" 2>&1; then stix_status=0; else stix_status=1; fi
if [ "$stix_status" -eq 0 ] && [ "$(grep -c '^OK ' "$scratch/stix.log")" -eq 1 ] && ! grep -q '^BAD ' "$scratch/stix.log"; then pass 'stix2-validator (pinned): the exported bundle is valid STIX 2.1'; else fail 'stix2-validator (pinned): the exported bundle is valid STIX 2.1'; redact <"$scratch/stix.log" | tail -n 15; fi


chk_csv_roundtrip() {
  sql 'TRUNCATE tt.tracked_iocs CASCADE' >/dev/null
  body_import csv <"$scratch/export.csv" >"$scratch/imp.json"
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d["dry_run"]=True; print(json.dumps(d))' "$scratch/imp.json" >"$scratch/imp-dry.json"
  req_raw POST ioc-tracker/import "$scratch/imp-dry.json"
  local dry_valid dry_n; dry_valid=$(pj 'd["valid"]'); dry_n=$(tracked_count)
  req_raw POST ioc-tracker/import "$scratch/imp.json"
  local now; now=$(snapshot "")
  last="dry run: valid $dry_valid, tracked after it $dry_n; import: $code added $(pj 'd["added"]'); equal: $([ "$now" = "$snap_all" ] && echo yes || echo no)"
  [ "$dry_valid" = 9 ] && [ "$dry_n" = 0 ] && [ "$code" = 200 ] && [ "$(pj 'd["added"]')" = 9 ] && [ "$now" = "$snap_all" ]
}
check 'CSV round trip: a dry run saves nothing; export, delete all, import restores every indicator with its tags, notes (formula text and a leading apostrophe intact), case, interval and status' chk_csv_roundtrip
chk_import_share() {
  # the CSV said share=false for all; the document can never switch sharing on
  local n; n=$(sql "SELECT count(*) FROM tt.tracked_iocs WHERE share")
  sql 'TRUNCATE tt.tracked_iocs CASCADE' >/dev/null
  printf 'value,share\nshare-import.net,true\n' | body_import csv '{}' >"$scratch/imp2.json"
  req_raw POST ioc-tracker/import "$scratch/imp2.json"
  local c1=$code; local s1; s1=$(sql "SELECT share FROM tt.tracked_iocs WHERE value_norm = 'share-import.net'")
  sql 'TRUNCATE tt.tracked_iocs CASCADE' >/dev/null
  printf 'value\nshare-import.net\n' | body_import csv '{"share":true}' >"$scratch/imp3.json"
  req_raw POST ioc-tracker/import "$scratch/imp3.json"
  local s2; s2=$(sql "SELECT share FROM tt.tracked_iocs WHERE value_norm = 'share-import.net'")
  last="shared after the round trip: $n; share=true in the file: $c1 -> $s1; share requested in the call: $s2"
  [ "$n" = 0 ] && [ "$c1" = 200 ] && [ "$s1" = f ] && [ "$s2" = t ]
}
check 'an import never turns sharing on from the file (a share column is ignored); only the call can' chk_import_share
chk_stix_roundtrip() {
  sql 'TRUNCATE tt.tracked_iocs CASCADE' >/dev/null
  body_import stix <"$scratch/export.stix.json" >"$scratch/imp4.json"
  req_raw POST ioc-tracker/import "$scratch/imp4.json"
  local now; now=$(snapshot "")
  last="import: $code added $(pj 'd["added"]'); equal: $([ "$now" = "$snap_stix" ] && echo yes || echo no)"
  [ "$code" = 200 ] && [ "$(pj 'd["added"]')" = 8 ] && [ "$now" = "$snap_stix" ]
}
check 'STIX round trip: export, delete all, import restores every indicator that has a pattern with its labels, description, case, interval and status' chk_stix_roundtrip
chk_strict_import() {
  local bad=""
  printf 'value,secret\nx.net,1\n' | body_import csv >"$scratch/s1.json"; req_raw POST ioc-tracker/import "$scratch/s1.json"; [ "$code" = 422 ] || bad="$bad [unknown column $code]"
  printf 'type,notes\ndomain,x\n' | body_import csv >"$scratch/s2.json"; req_raw POST ioc-tracker/import "$scratch/s2.json"; [ "$code" = 422 ] || bad="$bad [no value column $code]"
  printf 'value\n"unterminated\n' | body_import csv >"$scratch/s3.json"; req_raw POST ioc-tracker/import "$scratch/s3.json"; [ "$code" = 422 ] || bad="$bad [malformed csv $code]"
  printf 'value,tags\na.net\n' | body_import csv >"$scratch/s4.json"; req_raw POST ioc-tracker/import "$scratch/s4.json"; [ "$code" = 422 ] || bad="$bad [ragged csv $code]"
  printf '{"type":"indicator","pattern":"x"}' | body_import stix >"$scratch/s5.json"; req_raw POST ioc-tracker/import "$scratch/s5.json"; [ "$code" = 422 ] || bad="$bad [not a bundle $code]"
  printf '[1,2]' | body_import stix >"$scratch/s6.json"; req_raw POST ioc-tracker/import "$scratch/s6.json"; [ "$code" = 422 ] || bad="$bad [array $code]"
  printf '{"type":"bundle","objects":[]} trailing' | body_import stix >"$scratch/s7.json"; req_raw POST ioc-tracker/import "$scratch/s7.json"; [ "$code" = 422 ] || bad="$bad [trailing $code]"
  printf '{"type":"bundle","objects":[]}]' | body_import stix >"$scratch/s7b.json"; req_raw POST ioc-tracker/import "$scratch/s7b.json"; [ "$code" = 422 ] || bad="$bad [trailing bracket $code]"
  printf 'value\nx.net\n' | body_import yaml >"$scratch/s8.json"; req_raw POST ioc-tracker/import "$scratch/s8.json"; [ "$code" = 400 ] || bad="$bad [format $code]"
  printf 'value\n10.0.0.1\nmicrosoft.com\nok-import.net\n' | body_import csv >"$scratch/s9.json"; req_raw POST ioc-tracker/import "$scratch/s9.json"
  [ "$code" = 200 ] && [ "$(pj 'd["added"]')" = 1 ] && [ "$(pj 'len(d["rejected"])')" = 2 ] || bad="$bad [per-row filtering $code]"
  python3 - >"$scratch/s10.json" <<'PY'
import json
objs = [
    {"type": "indicator", "spec_version": "2.1", "id": "indicator--00000000-0000-4000-8000-000000000001", "pattern_type": "stix", "pattern": "[ipv4-addr:value = '45.9.148.41']"},
    {"type": "indicator", "pattern_type": "stix", "pattern": "[ipv4-addr:value = '45.9.148.42' OR ipv4-addr:value = '45.9.148.43']"},
    {"type": "indicator", "pattern_type": "stix", "pattern": "[ipv4-addr:value = '10.1.1.1']"},
    {"type": "indicator", "pattern_type": "pcre", "pattern": "45.9.148.44"},
    {"type": "indicator", "pattern_type": "stix", "pattern": "[domain-name:value = 'stix-ok.net']", "x_tt_recheck_seconds": 10},
    {"type": "malware", "name": "x"},
]
print(json.dumps({"format": "stix", "data": json.dumps({"type": "bundle", "id": "bundle--00000000-0000-4000-8000-000000000002", "objects": objs})}))
PY
  req_raw POST ioc-tracker/import "$scratch/s10.json"
  [ "$code" = 200 ] && [ "$(pj 'd["added"]')" = 1 ] && [ "$(pj 'len(d["rejected"])')" = 4 ] && [ "$(pj 'd["skipped"]')" = 1 ] \
    && [ "$(sql "SELECT count(*) FROM tt.tracked_iocs WHERE value_norm IN ('45.9.148.42', '45.9.148.43', '45.9.148.44', '10.1.1.1', 'stix-ok.net')")" = 0 ] || bad="$bad [stix patterns: $code $(pj 'd')]"
  last="unexpected:$bad"
  [ -z "$bad" ]
}
check 'imports are strict: an unknown or duplicate column, a CSV without a value column, malformed or ragged CSV, a STIX document that is not a bundle or has trailing data, an unknown format are refused; private, benign, compound, non-STIX and out-of-range rows are rejected one by one' chk_strict_import

# ── Scenario: hits API and audit, then roles ──────────────────────────────
sql 'TRUNCATE tt.tracked_iocs CASCADE' >/dev/null

# ── Scenario: the tracker and the provider switched off make zero calls ───
avoid_midnight
reset_state
T_ENABLED=true P_ENABLED=false P_CAP=1000 SRC_ON=false
apply_config
settle
track watch-host.net true
B=$iid
track quiet-host.net false
A=$iid
fx_ioc_set watch-host.net '{"verdict":"benign","score":0,"tags":[],"related":[]}'
scn_off() {
  sleep 9
  off_calls=$(fx_ioc_total)
  off_lookups=$(sql 'SELECT count(*) FROM tt.ioc_lookups')
  off_state=$(sql "SELECT count(*) FROM tt.integration_state WHERE integration_id LIKE 'ioc:%'")
  off_proxy=$(proxy_seen 'mock.test')
}
scn_off
chk_provider_off() { last="mock requests: $off_calls; lookups: $off_lookups; state rows: $off_state; proxy lines naming mock.test: $off_proxy"; [ "$off_calls" = 0 ] && [ "$off_lookups" = 0 ] && [ "$off_state" = 0 ] && [ "$off_proxy" = 0 ]; }
check 'a due, shared indicator is not looked up while the provider is off: no request (fixture and proxy), no lookup, no counted call' chk_provider_off
chk_tracker_off() {
  T_ENABLED=false P_ENABLED=true
  apply_config
  settle
  sleep 6
  local calls; calls=$(fx_ioc_total)
  req POST ioc-tracker/iocs '{"value":"off-switch.net"}'; local c=$code
  req POST ioc-tracker/import "{\"format\":\"csv\",\"data\":\"value\\noff-switch.net\"}"; local d=$code
  last="mock requests with the tracker off: $calls; submit: $c; import: $d"
  T_ENABLED=true P_ENABLED=false
  apply_config
  [ "$calls" = 0 ] && [ "$c" = 409 ] && [ "$d" = 409 ]
}
check 'with ioc_tracker.enabled false the worker makes no lookup although a provider is on and an indicator is due, and submit and import are refused (409)' chk_tracker_off
settle

# ── Scenario: share off = zero outbound calls; share on = looked up ───────
avoid_midnight
fx_ioc_reset
fx_ioc_set watch-host.net '{"verdict":"benign","score":0,"tags":[],"related":[]}'
P_ENABLED=true P_CAP=1000
apply_config
settle
scn_share() {
  poll 40 fx_ioc_for_ge watch-host.net 1 || true
  sleep 8
  proxy_before=$(proxy_seen 'mock.test')
  share_calls_a=$(fx_ioc_for quiet-host.net)
  share_calls_b=$(fx_ioc_for watch-host.net)
  share_lookups_a=$(lookups_of "$A")
  share_proxy_a=$(proxy_seen 'quiet-host')
  req POST ioc-tracker/iocs/bulk-action "{\"ids\":[$A],\"action\":\"recheck\"}"
  share_queued=$(pj 'd["queued"]')
  share_notshared=$(pj 'd["not_shared"]')
  sleep 7
  share_calls_a2=$(fx_ioc_for quiet-host.net)
}
scn_share
chk_share_off() { last="requests naming quiet-host.net: $share_calls_a, after a re-check request: $share_calls_a2 (queued $share_queued, not shared $share_notshared); lookups $share_lookups_a; proxy lines naming it: $share_proxy_a"; [ "$share_calls_a" = 0 ] && [ "$share_calls_a2" = 0 ] && [ "$share_lookups_a" = 0 ] && [ "$share_proxy_a" = 0 ] && [ "$share_queued" = 0 ] && [ "$share_notshared" = 1 ]; }
check 'an indicator with share off makes zero outbound calls, due or re-check requested (fixture log, proxy log, no lookup row)' chk_share_off
chk_share_on() { last="requests naming watch-host.net: $share_calls_b; proxy lines naming mock.test: $proxy_before; lookups: $(lookups_of "$B"); checked: $(sql "SELECT last_checked_at IS NOT NULL FROM tt.tracked_iocs WHERE id = $B")"; [ "$share_calls_b" = 1 ] && [ "$proxy_before" -ge 1 ] && [ "$(lookups_of "$B")" = 1 ] && [ "$(sql "SELECT last_checked_at IS NOT NULL FROM tt.tracked_iocs WHERE id = $B")" = t ]; }
check 'a shared, active, due indicator is looked up exactly once through the egress proxy and its result stored' chk_share_on
leak_noshare() { last="requests naming quiet-host.net with the share check removed: $share_calls_a"; [ "$share_calls_a" -ge 1 ]; }
chk_not_interval() { sleep 4; last="requests naming watch-host.net after more seconds: $(fx_ioc_for watch-host.net)"; [ "$(fx_ioc_for watch-host.net)" = 1 ]; }
check 'an indicator is not looked up again before its interval (24h; 24 minutes at this speed)' chk_not_interval
chk_share_flip() {
  req PATCH "ioc-tracker/iocs/$A" '{"share":true}'
  poll 30 fx_ioc_for_ge quiet-host.net 1 || true
  last="requests naming quiet-host.net after share was turned on: $(fx_ioc_for quiet-host.net)"
  [ "$(fx_ioc_for quiet-host.net)" = 1 ]
}
check 'turning share on makes the next pass look the indicator up' chk_share_flip
req PATCH "ioc-tracker/iocs/$A" '{"share":false}'
scn_stale_batch() {
  fx_ioc_delay slow-host.net 15000 # longer than web's 10 s request deadline
  track slow-host.net false; S1=$iid
  track stale-host.net false; S2=$iid
  # both become due in the same statement, so one pass lists both (slow first)
  sql "UPDATE tt.tracked_iocs SET share = true WHERE id IN ($S1, $S2)" >/dev/null
  poll 40 fx_ioc_for_ge slow-host.net 1 || true
  # the slow lookup is in flight; the second indicator is unshared now
  req PATCH "ioc-tracker/iocs/$S2" '{"share":false}'; stale_patch=$code
  # the indicator whose lookup is in flight can be edited at once: no lock is held during the request
  local t0; t0=$(date +%s)
  req PATCH "ioc-tracker/iocs/$S1" '{"notes":"edited during its lookup"}'; inflight_patch=$code inflight_secs=$(($(date +%s) - t0))
  sleep 18
  stale_calls=$(fx_ioc_for stale-host.net)
  stale_lookups=$(lookups_of "$S2")
  slow_lookups=$(lookups_of "$S1")
  req PATCH "ioc-tracker/iocs/$S1" '{"share":false}'
}
scn_stale_batch
chk_stale_batch() { last="unshare during the pass: $stale_patch; requests naming stale-host.net: $stale_calls, its lookups: $stale_lookups; lookups of the slow one: $slow_lookups"; [ "$stale_patch" = 200 ] && [ "$stale_calls" = 0 ] && [ "$stale_lookups" = 0 ] && [ "$slow_lookups" = 1 ]; }
check 'an indicator unshared while its pass is running (listed as due, before its turn) is never looked up' chk_stale_batch
chk_inflight_edit() { last="edit of the indicator whose 15 s lookup is in flight: $inflight_patch after ${inflight_secs}s"; [ "$inflight_patch" = 200 ] && [ "$inflight_secs" -le 5 ]; }
check 'an indicator can be edited while its own slow lookup is in flight (the edit does not wait for the provider)' chk_inflight_edit
scn_reserve_wait() {
  track reserve-host.net false; RW=$iid
  # hold the provider's allowance row: the worker's reservation waits on it
  sql "BEGIN; SELECT 1 FROM tt.integration_state WHERE integration_id = 'ioc:mock' FOR UPDATE; SELECT pg_sleep(20); COMMIT" >/dev/null 2>&1 &
  local holder=$!
  sleep 1
  sql "UPDATE tt.tracked_iocs SET share = true WHERE id = $RW" >/dev/null
  rw_blocked=no
  poll 20 sql_ge "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query ILIKE '%integration_state%' AND pid <> pg_backend_pid()" 1 && rw_blocked=yes
  # unshared while the worker waits to reserve
  req PATCH "ioc-tracker/iocs/$RW" '{"share":false}'; rw_patch=$code
  wait "$holder" 2>/dev/null || true
  sleep 4
  rw_calls=$(fx_ioc_for reserve-host.net)
}
scn_reserve_wait
chk_reserve_wait() { last="worker seen waiting on the allowance row: $rw_blocked; unshare: $rw_patch; requests naming reserve-host.net afterwards: $rw_calls"; [ "$rw_blocked" = yes ] && [ "$rw_patch" = 200 ] && [ "$rw_calls" = 0 ]; }
check 'an indicator unshared while the worker waits to reserve its request is not looked up (the check comes after the reservation)' chk_reserve_wait

# ── Scenario: a changed answer creates a lookup-change hit ────────────────
scn_change() {
  lookups_before=$(lookups_of "$B")
  hits_first=$(hits_of "$B" lookup-change)
  fx_ioc_set watch-host.net '{"verdict":"malicious","score":85,"tags":["emotet"],"related":["bad-related.org"]}'
  req POST ioc-tracker/iocs/bulk-action "{\"ids\":[$B],\"action\":\"recheck\"}"
  poll 30 sql_ge "SELECT count(*) FROM tt.ioc_lookups WHERE tracked_ioc_id = $B" 2 || true
  sleep 2
  hits_changed=$(hits_of "$B" lookup-change)
  changed_at=$(sql "SELECT changed_at IS NOT NULL FROM tt.tracked_iocs WHERE id = $B")
  # the same answer again: a lookup, no new hit
  req POST ioc-tracker/iocs/bulk-action "{\"ids\":[$B],\"action\":\"recheck\"}"
  poll 30 sql_ge "SELECT count(*) FROM tt.ioc_lookups WHERE tracked_ioc_id = $B" 3 || true
  sleep 2
  hits_same=$(hits_of "$B" lookup-change)
  lookups_after=$(lookups_of "$B")
}
scn_change
chk_change() { last="lookups before $lookups_before, after $lookups_after; hits after the first lookup $hits_first, after the changed answer $hits_changed, after the same answer again $hits_same; changed_at set: $changed_at"; [ "$lookups_before" = 1 ] && [ "$hits_first" = 0 ] && [ "$hits_changed" = 1 ] && [ "$hits_same" = 1 ] && [ "$lookups_after" = 3 ] && [ "$changed_at" = t ]; }
check 'a changed mock answer creates one lookup-change hit and sets changed_at; the first answer and an unchanged one create none' chk_change
chk_change_api() {
  req GET "ioc-tracker/iocs/$B"
  last="status $code; lookups $(pj 'len(d["lookups"])'); latest $(pj 'd["latest"]["mock"]["verdict"]'); hits $(pj '[(h["kind"], h["seen"]) for h in d["hits"]]')"
  [ "$code" = 200 ] && [ "$(pj 'len(d["lookups"])')" = 3 ] && [ "$(pj 'd["latest"]["mock"]["verdict"]')" = malicious ] && [ "$(pj 'd["latest"]["mock"]["tags"]')" = "['emotet']" ] \
    && [ "$(pj 'd["hits"][0]["kind"]')" = lookup-change ] && [ "$(pj 'd["hits"][0]["lookup"]["verdict"]')" = malicious ] && [ "$(pj 'd["ioc"]["unseen_hits"]')" = 1 ] \
    && [ "$(pj 'd["ioc"]["sources_checked"]')" = 1 ] && [ "$(pj 'd["ioc"]["sources_flagged"]')" = 1 ] && [ "$(pj 'd["ioc"]["changed_at"] is not None')" = True ]
}
check 'the detail shows the lookup history, the provider panel (verdict, tags), the hit, "1 of 1 sources flagged" and the changed time' chk_change_api
chk_hits_api() {
  local bad=""
  req GET 'ioc-tracker/hits'
  [ "$code" = 200 ] && [ "$(pj 'd["unseen"]')" = 1 ] && [ "$(pj 'd["hits"][0]["ioc"]["display"]')" = 'watch-host[.]net' ] && [ "$(pj 'd["hits"][0]["seen"]')" = False ] || bad="$bad [list]"
  local hid; hid=$(pj 'd["hits"][0]["id"]')
  req POST ioc-tracker/hits/seen "{\"ids\":[$hid]}"; [ "$code" = 200 ] && [ "$(pj 'd["marked"]')" = 1 ] || bad="$bad [seen $code]"
  req GET 'ioc-tracker/hits?unseen=1'; [ "$(pj 'len(d["hits"])')" = 0 ] && [ "$(pj 'd["unseen"]')" = 0 ] || bad="$bad [unseen after]"
  req POST ioc-tracker/hits/seen '{}'; [ "$code" = 400 ] || bad="$bad [neither $code]"
  req POST ioc-tracker/hits/seen "{\"ids\":[1],\"all\":true}"; [ "$code" = 400 ] || bad="$bad [both $code]"
  req GET 'ioc-tracker/hits?limit=0'; [ "$code" = 400 ] || bad="$bad [limit $code]"
  last="unexpected:$bad"
  [ -z "$bad" ]
}
check 'hits API: list (with the defanged indicator and the lookup), mark seen by id, unseen filter, and refusals' chk_hits_api

# ── Scenario: archived indicators are not re-checked ──────────────────────
chk_archived() {
  req PATCH "ioc-tracker/iocs/$B" '{"status":"archived"}'
  local before after n
  before=$(fx_ioc_for watch-host.net)
  websql "UPDATE tt.tracked_iocs SET recheck_requested_at = now() WHERE id = $B" >/dev/null
  req POST ioc-tracker/iocs/bulk-action "{\"ids\":[$B],\"action\":\"recheck\"}"; n=$(pj 'd["queued"]')
  sleep 8
  after=$(fx_ioc_for watch-host.net)
  last="requests before: $before, after a re-check request on the archived indicator: $after (bulk queued $n)"
  [ "$before" = "$after" ] && [ "$n" = 0 ]
}
check 'an archived indicator is not re-checked, even with a re-check requested' chk_archived
req PATCH "ioc-tracker/iocs/$B" '{"status":"active"}'

# ── Scenario: a hostile provider answer is stored as a category ───────────
scn_hostile() {
  fx_ioc_set garbage-host.net 'SERVER-SAID-THIS not json'
  track garbage-host.net true
  G=$iid
  poll 30 sql_ge "SELECT count(*) FROM tt.ioc_lookups WHERE tracked_ioc_id = $G" 1 || true
  hostile_err=$(sql "SELECT coalesce(error, '') FROM tt.ioc_lookups WHERE tracked_ioc_id = $G ORDER BY id LIMIT 1")
  hostile_hits=$(sql "SELECT count(*) FROM tt.ioc_hits WHERE tracked_ioc_id = $G")
}
scn_hostile
chk_hostile() { last="stored error '$hostile_err'; hits $hostile_hits"; [ -n "$hostile_err" ] && [[ $hostile_err != *SERVER-SAID-THIS* ]] && [ "$hostile_hits" = 0 ]; }
check 'a failed or hostile provider answer is stored as a category, never the words the server sent, and creates no hit' chk_hostile
leak_errtext() { last="stored error '$hostile_err'"; [[ $hostile_err == *SERVER-SAID-THIS* ]]; }
chk_raw_oversize() {
  # about 60 KB of JSON text, but well over 64 KiB as stored jsonb (each number is a numeric datum)
  fx_ioc_set raw-host.net "$(python3 -c 'import json; print(json.dumps({"verdict": "malicious", "score": 70, "tags": ["big"], "related": [], "padding": [0] * 30000}, separators=(",", ":")))')"
  track raw-host.net true; local X=$iid
  poll 30 sql_ge "SELECT count(*) FROM tt.ioc_lookups WHERE tracked_ioc_id = $X" 1 || true
  local row; row=$(sql "SELECT coalesce(verdict, '') || ' ' || (raw_json IS NULL) || ' ' || (error IS NULL) FROM tt.ioc_lookups WHERE tracked_ioc_id = $X ORDER BY id LIMIT 1")
  last="requests naming raw-host.net: $(fx_ioc_for raw-host.net); lookup (verdict, raw dropped, no error): '$row'; checked: $(sql "SELECT last_checked_at IS NOT NULL FROM tt.tracked_iocs WHERE id = $X")"
  req PATCH "ioc-tracker/iocs/$X" '{"share":false}'
  [ "$row" = 'malicious true true' ] && [ "$(fx_ioc_for raw-host.net)" = 1 ]
}
check 'a provider answer too large to keep as stored raw JSON keeps its verdict and check time (the raw part is dropped) and is not asked again' chk_raw_oversize
chk_raw_nul() {
  # valid JSON that jsonb refuses (a NUL escape)
  fx_ioc_set nul-host.net '{"verdict":"suspicious","score":40,"tags":["nul\u0000tag"],"related":[],"padding":"\u0000"}'
  track nul-host.net true; local X=$iid
  poll 30 sql_ge "SELECT count(*) FROM tt.ioc_lookups WHERE tracked_ioc_id = $X" 1 || true
  local row; row=$(sql "SELECT coalesce(verdict, '') || ' ' || (raw_json IS NULL) || ' ' || (error IS NULL) FROM tt.ioc_lookups WHERE tracked_ioc_id = $X ORDER BY id LIMIT 1")
  local tags; tags=$(sql "SELECT summary_json->>'tags' FROM tt.ioc_lookups WHERE tracked_ioc_id = $X ORDER BY id LIMIT 1")
  last="requests naming nul-host.net: $(fx_ioc_for nul-host.net); lookup (verdict, raw dropped, no error): '$row'; tags: $tags"
  req PATCH "ioc-tracker/iocs/$X" '{"share":false}'
  [ "$row" = 'suspicious true true' ] && [ "$tags" = '["nultag"]' ] && [ "$(fx_ioc_for nul-host.net)" = 1 ]
}
check 'a provider answer that is valid JSON but not storable as jsonb (a NUL escape in the raw answer and in a tag) keeps its verdict; the raw part is dropped and the tag cleaned' chk_raw_nul

# ── Scenario: the provider's daily cap stops the lookups ──────────────────
avoid_midnight
scn_cap() {
  reset_state
  P_ENABLED=true P_CAP=3 T_ENABLED=true
  apply_config
  settle
  local i
  for i in 1 2 3 4 5; do track "cap$i-host.net" true; done
  poll 30 fx_ioc_ge 3 || true
  sleep 8
  cap_calls=$(fx_ioc_total)
  cap_state=$(state_calls)
  cap_order=$(fx_ioc | awk '{print $2}' | head -n 3 | tr '\n' ' ')
  cap_lookups=$(sql 'SELECT count(*) FROM tt.ioc_lookups')
}
scn_cap
chk_cap() { last="requests $cap_calls (want 3); counted $cap_state; lookups stored $cap_lookups; first three: $cap_order"; [ "$cap_calls" = 3 ] && [ "$cap_state" = 3 ] && [ "$cap_lookups" = 3 ]; }
check 'cap: with a daily cap of 3 and five due indicators exactly 3 requests go out in 8+ seconds of passes, and 3 are counted' chk_cap
chk_cap_order() { last="queries: $cap_order"; [ "$cap_order" = 'cap1-host.net cap2-host.net cap3-host.net ' ]; }
check 'order: the never-checked indicators are taken oldest first' chk_cap_order
chk_cap_raise() {
  P_CAP=100
  apply_config
  settle
  poll 30 fx_ioc_ge 5 || true
  sleep 3
  last="requests after the cap was raised: $(fx_ioc_total); counted: $(state_calls)"
  [ "$(fx_ioc_total)" = 5 ] && [ "$(state_calls)" = 5 ]
}
check 'raising the cap lets the remaining two be looked up (5 requests, 5 counted), and nothing is looked up twice' chk_cap_raise
chk_cap_zero() {
  reset_state
  P_CAP=0
  apply_config
  settle
  track cap0-host.net true
  sleep 7
  last="requests with a cap of 0: $(fx_ioc_total)"
  [ "$(fx_ioc_total)" = 0 ]
}
check 'a daily cap of 0 sends nothing (fail closed)' chk_cap_zero

# ── Scenario: local cross-reference and feed-mention hits ─────────────────
scn_feed() {
  reset_state
  P_ENABLED=false P_CAP=1000 SRC_ON=true
  apply_config
  settle
  fx_feed_add 'Old report' 'Earlier campaign used hxxp://late-add[.]org/x as a staging host.'
  poll 40 sql_ge "SELECT count(*) FROM tt.item_iocs ii JOIN tt.iocs x ON x.id = ii.ioc_id WHERE x.value_norm = 'late-add.org'" 1 || true
  track late-add.org false
  LATE=$iid
  track beacon-host.net false
  BEA=$iid
  track arch-host.net false '"status":"archived"'
  ARC=$iid
  sleep 6
  feed_old_hits=$(sql "SELECT count(*) FROM tt.ioc_hits WHERE tracked_ioc_id = $LATE")
  fx_feed_add 'New report' 'The implant calls home to hxxps://beacon-host[.]net/gate.php and, in older builds, to arch-host[.]net.'
  poll 40 sql_ge "SELECT count(*) FROM tt.ioc_hits WHERE tracked_ioc_id = $BEA" 1 || true
  sleep 8
  feed_hits=$(hits_of "$BEA" feed-mention)
  feed_arch=$(sql "SELECT count(*) FROM tt.ioc_hits WHERE tracked_ioc_id = $ARC")
  fx_feed_add 'Second report' 'More on beacon-host[.]net and its gate.'
  poll 40 sql_ge "SELECT count(*) FROM tt.ioc_hits WHERE tracked_ioc_id = $BEA" 2 || true
  sleep 6
  feed_hits2=$(hits_of "$BEA" feed-mention)
  feed_items2=$(sql "SELECT count(DISTINCT item_id) FROM tt.ioc_hits WHERE tracked_ioc_id = $BEA")
}
scn_feed
chk_feed_hit() { last="hits for beacon-host.net after one new item: $feed_hits; after a second item: $feed_hits2 (distinct items $feed_items2)"; [ "$feed_hits" = 1 ] && [ "$feed_hits2" = 2 ] && [ "$feed_items2" = 2 ]; }
check 'a fixture feed item that mentions a tracked indicator creates one feed-mention hit, once per item and indicator however many passes run; a second item makes a second' chk_feed_hit
chk_feed_old() { last="hits for the indicator an earlier item mentions (added later): $feed_old_hits; archived indicator: $feed_arch"; [ "$feed_old_hits" = 0 ] && [ "$feed_arch" = 0 ]; }
check 'an item collected before the indicator was tracked and a mention of an archived indicator create no hit' chk_feed_old
chk_feed_seen_in() {
  req GET 'ioc-tracker/iocs?status=all&limit=200'
  last="$(pj '[(r["display"], r["seen_in_feed_items"], r["unseen_hits"]) for r in d["iocs"]]')"
  [ "$(pj '{r["display"]: r["seen_in_feed_items"] for r in d["iocs"]}["late-add[.]org"]')" = 1 ] && [ "$(pj '{r["display"]: r["seen_in_feed_items"] for r in d["iocs"]}["beacon-host[.]net"]')" = 2 ] \
    && [ "$(pj '{r["display"]: r["unseen_hits"] for r in d["iocs"]}["beacon-host[.]net"]')" = 2 ]
}
check 'the list says "seen in N feed items" from the collected items (history included) and counts unseen hits' chk_feed_seen_in
chk_feed_detail() {
  req GET "ioc-tracker/iocs/$BEA"
  last="feed items $(pj '[i["title"] for i in d["feed_items"]]'); hits $(pj '[(h["kind"], h["item"]["title"] if h["item"] else None) for h in d["hits"]]')"
  [ "$(pj 'sorted(i["title"] for i in d["feed_items"])')" = "['New report', 'Second report']" ] && [ "$(pj 'sorted(h["item"]["title"] for h in d["hits"])')" = "['New report', 'Second report']" ] \
    && [ "$(pj 'all(h["kind"] == "feed-mention" for h in d["hits"])')" = True ]
}
check 'the detail lists the items that mention the indicator (local data) and the hits point at them' chk_feed_detail
chk_feed_hits_order() {
  local first_hit
  first_hit=$(sql "SELECT min(id) FROM tt.ioc_hits WHERE tracked_ioc_id = $BEA")
  req POST ioc-tracker/hits/seen "{\"ids\":[$first_hit]}"
  req GET 'ioc-tracker/hits'
  last="seen flags in list order: $(pj '[h["seen"] for h in d["hits"]]')"
  [ "$(pj '[h["seen"] for h in d["hits"]]')" = "[False, True]" ] && [ "$(pj 'd["unseen"]')" = 1 ] && [ "$(pj 'd["hits"][0]["item"]["source"]')" = fx-ioc ]
}
check 'hits are listed unseen first, with the source of the item' chk_feed_hits_order
leak_dedupe() { last="hits for beacon-host.net with the dedupe removed: $feed_hits (one item)"; [ "$feed_hits" -ge 2 ]; }

# ── Scenario: tracked limit ───────────────────────────────────────────────
chk_max_tracked() {
  reset_state
  T_MAX=3 SRC_ON=false
  apply_config
  settle
  track max1-host.net false; track max2-host.net false; track max3-host.net false
  req POST ioc-tracker/iocs '{"value":"max4-host.net"}'; local a=$code
  req POST ioc-tracker/iocs/bulk '{"rows":[{"type":"domain","value":"max5-host.net"}]}'; local b=$code
  req POST ioc-tracker/iocs '{"value":"max1-host.net"}'; local c=$code
  # one place left, eight submissions at once: exactly one gets it
  sql "DELETE FROM tt.tracked_iocs WHERE value_norm = 'max3-host.net'" >/dev/null
  local n pids=()
  for n in 1 2 3 4 5 6 7 8; do
    printf 'race%s-host.net\n' "$n" >>"$indicators"
    curl -sk --noproxy '*' --max-time 20 -o /dev/null -X POST -H "Cookie: $(jar)" -H "X-TT-CSRF: $CSRF" -H 'Content-Type: application/json' \
      --data "{\"value\":\"race$n-host.net\"}" "$base_url/api/ioc-tracker/iocs" &
    pids+=($!)
  done
  wait "${pids[@]}"
  local raced; raced=$(sql "SELECT count(*) FROM tt.tracked_iocs WHERE value_norm LIKE 'race%'")
  last="the fourth: $a; bulk: $b; an existing one: $c; concurrent submissions for one place: $raced taken; tracked: $(tracked_count)"
  T_MAX=5000
  apply_config
  [ "$a" = 409 ] && [ "$b" = 409 ] && [ "$c" = 200 ] && [ "$raced" = 1 ] && [ "$(tracked_count)" = 3 ]
}
check 'ioc_tracker.max_tracked is enforced (409), also against concurrent submissions, and an indicator already tracked is still answered' chk_max_tracked
settle

# ── Scenario: database roles ──────────────────────────────────────────────
reset_state
track role-host.net true
R=$iid
wsql "INSERT INTO tt.ioc_lookups (tracked_ioc_id, provider, verdict) VALUES ($R, 'role-check', 'benign')" >/dev/null
sql "INSERT INTO tt.ioc_hits (tracked_ioc_id, kind) VALUES ($R, 'lookup-change')" >/dev/null
chk_roles_web() {
  a=$(websql "INSERT INTO tt.ioc_lookups (tracked_ioc_id, provider) VALUES ($R, 'x')")
  b=$(websql "INSERT INTO tt.ioc_hits (tracked_ioc_id, kind) VALUES ($R, 'feed-mention')")
  c=$(websql "UPDATE tt.ioc_lookups SET verdict = 'malicious'")
  d=$(websql "DELETE FROM tt.ioc_lookups")
  e=$(websql "DELETE FROM tt.ioc_hits")
  f=$(websql "UPDATE tt.ioc_hits SET kind = 'feed-mention'")
  g=$(websql "UPDATE tt.ioc_hits SET seen = true WHERE false")
  h=$(websql "UPDATE tt.tracked_iocs SET last_checked_at = now() WHERE false")
  i=$(websql "UPDATE tt.tracked_iocs SET changed_at = now() WHERE false")
  j=$(websql "UPDATE tt.tracked_iocs SET value_norm = 'x' WHERE false")
  k=$(websql "INSERT INTO tt.tracked_iocs (type, value_norm, added_by, last_checked_at) SELECT 'domain', 'forged.net', id, now() FROM tt.users")
  l=$(websql "UPDATE tt.tracked_iocs SET notes = 'x' WHERE false")
  m=$(websql "UPDATE tt.tracked_iocs SET recheck_requested_at = now() WHERE false")
  n=$(websql "INSERT INTO tt.tracked_iocs (type, value_norm, recheck_interval, added_by) SELECT 'domain', 'short-interval.net', interval '30 minutes', id FROM tt.users")
  o=$(websql "INSERT INTO tt.tracked_iocs (type, value_norm, added_by) SELECT 'filename', 'evil.exe', id FROM tt.users")
  last="lookup insert: $a | hit insert: $b | lookup update: $c | lookup delete: $d | hit delete: $e | hit kind: $f | hit seen: $g | last_checked_at: $h | changed_at: $i | value: $j | insert with last_checked_at: $k | notes: $l | recheck request: $m | 30 minute interval: $n | filename type: $o"
  [[ $a == *'permission denied'* ]] && [[ $b == *'permission denied'* ]] && [[ $c == *'permission denied'* ]] && [[ $d == *'permission denied'* ]] && [[ $e == *'permission denied'* ]] \
    && [[ $f == *'permission denied'* ]] && [[ $g != *ERROR* ]] && [[ $h == *'permission denied'* ]] && [[ $i == *'permission denied'* ]] && [[ $j == *'permission denied'* ]] \
    && [[ $k == *'permission denied'* ]] && [[ $l != *ERROR* ]] && [[ $m != *ERROR* ]] && [[ $n == *tracked_iocs_interval_check* ]] && [[ $o == *tracked_iocs_type_check* ]]
}
chk_roles_recheck_time() {
  local id a b
  id=$(sql "INSERT INTO tt.tracked_iocs (type, value_norm, added_by) SELECT 'domain', 'recheck-role.net', id FROM tt.users RETURNING id")
  a=$(websql "UPDATE tt.tracked_iocs SET recheck_requested_at = 'infinity' WHERE id = $id")
  b=$(sql "SELECT recheck_requested_at <= now() FROM tt.tracked_iocs WHERE id = $id")
  websql "UPDATE tt.tracked_iocs SET recheck_requested_at = '1970-01-01' WHERE id = $id" >/dev/null
  local c; c=$(sql "SELECT recheck_requested_at > now() - interval '1 minute' FROM tt.tracked_iocs WHERE id = $id")
  sql "DELETE FROM tt.tracked_iocs WHERE id = $id" >/dev/null
  last="web sets 'infinity': '$a', stored no later than now: $b; a past time is stored as now too: $c"
  [[ $a != *ERROR* ]] && [ "$b" = t ] && [ "$c" = t ]
}
check 'a re-check request is stamped by the database: web writing a far-future or past time stores now()' chk_roles_recheck_time
check 'web cannot insert, update or delete lookups or hits (only mark a hit seen) nor write the worker'"'"'s columns of a tracked indicator; its own columns work; the table bounds (interval, type) hold' chk_roles_web
chk_roles_worker() {
  a=$(wsql "UPDATE tt.tracked_iocs SET notes = 'x'")
  b=$(wsql "INSERT INTO tt.tracked_iocs (type, value_norm, added_by) SELECT 'domain', 'w.net', id FROM tt.users")
  c=$(wsql "DELETE FROM tt.tracked_iocs")
  d=$(wsql "UPDATE tt.tracked_iocs SET share = true")
  e=$(wsql "UPDATE tt.ioc_hits SET seen = true")
  f=$(wsql "UPDATE tt.ioc_lookups SET verdict = 'malicious'")
  g=$(wsql "UPDATE tt.tracked_iocs SET last_checked_at = now(), changed_at = now() WHERE false")
  h=$(wsql "SELECT count(*) FROM tt.tracked_iocs")
  i=$(sql "BEGIN; SET LOCAL ROLE tt_worker; INSERT INTO tt.ioc_lookups (tracked_ioc_id, provider) VALUES ($R, 'worker-ok'); INSERT INTO tt.ioc_hits (tracked_ioc_id, kind) VALUES ($R, 'feed-mention'); DELETE FROM tt.ioc_lookups WHERE provider = 'worker-ok'; ROLLBACK")
  last="notes: $a | insert: $b | delete: $c | share: $d | hit seen: $e | lookup update: $f | its two columns: $g | read: $h | lookup and hit writes: $i"
  [[ $a == *'permission denied'* ]] && [[ $b == *'permission denied'* ]] && [[ $c == *'permission denied'* ]] && [[ $d == *'permission denied'* ]] && [[ $e == *'permission denied'* ]] \
    && [[ $f == *'permission denied'* ]] && [[ $g != *ERROR* ]] && [[ $h =~ ^[0-9]+$ ]] && [[ $i != *ERROR* ]]
}
check 'the worker cannot edit, insert or delete tracked indicators (it updates last_checked_at and changed_at only), cannot edit lookups or hits, and can write them'"'"' rows' chk_roles_worker

# ── Audit and proxy ───────────────────────────────────────────────────────
chk_audit() {
  local actions leaked=0 v
  actions=$(sql "SELECT string_agg(DISTINCT action, ' ' ORDER BY action) FROM tt.audit_log WHERE action LIKE 'ioc.%'")
  while IFS= read -r v; do
    [ -n "$v" ] || continue
    n=$(sql "SELECT count(*) FROM tt.audit_log WHERE position(lower('$v') in lower(coalesce(detail_json::text, '') || coalesce(target, ''))) > 0")
    [ "$n" = 0 ] || { leaked=$((leaked + n)); printf 'audit rows naming %s: %s\n' "$v" "$n" >>"$scratch/audit-leak.txt"; }
  done < <(sort -u "$indicators")
  last="actions: $actions; rows naming one of $(sort -u "$indicators" | wc -l | tr -d ' ') submitted values: $leaked"
  [ "$leaked" = 0 ] && for a in ioc.add ioc.add.bulk ioc.update ioc.delete ioc.archive ioc.unarchive ioc.recheck ioc.import ioc.hits.seen; do [[ " $actions " == *" $a "* ]] || { last="$last; missing $a"; return 1; }; done
}
check 'every write is in the audit log (add, bulk, update, delete, archive, unarchive, re-check, import, hits seen) by id, type and count, and no row carries an indicator value' chk_audit
chk_audit_shape() {
  local keys
  keys=$(sql "SELECT string_agg(DISTINCT k, ' ' ORDER BY k) FROM tt.audit_log, jsonb_object_keys(detail_json) AS k WHERE action LIKE 'ioc.%'")
  last="detail keys: $keys"
  [ -n "$keys" ] && [ "$(tr ' ' '\n' <<<"$keys" | grep -cvxE 'count|ids|types|fields|all')" = 0 ]
}
check 'audit details hold only the keys count, ids, types, fields and all' chk_audit_shape
chk_proxy_hosts() {
  local v bad="" host n
  while IFS= read -r v; do
    [ -n "$v" ] || continue
    host=${v#*://}; host=${host%%/*}; host=${host#*@}; host=${host%%\?*}
    case "$host" in *[!A-Za-z0-9.:-]*) continue ;; esac
    n=$(proxy_seen "$host")
    [ "$n" = 0 ] || bad="$bad $host=$n"
  done < <(sort -u "$accepted")
  last="indicator hosts that appear in the proxy log:${bad:- none} (of $(sort -u "$accepted" | wc -l | tr -d ' ') accepted)"
  [ -z "$bad" ] && [ "$(proxy_seen 'mock.test')" -ge 1 ] && [ "$(proxy_seen 'feeds.test')" -ge 1 ]
}
check 'the proxy log shows connections to the provider (mock.test) and the feed (feeds.test) and to no indicator host: an indicator is never contacted' chk_proxy_hosts
chk_logs_clean() {
  local w
  w=$(docker logs "$(cid worker)" 2>&1 | grep -c 'dropper-host\|quiet-host\|watch-host\|beacon-host' || true)
  last="worker log lines naming a tracked indicator: $w"
  [ "$w" = 0 ]
}
check 'the worker did not log a tracked indicator' chk_logs_clean
chk_summary() {
  req GET ioc-tracker
  last="$(cat "$scratch/resp.json" | head -c 300)"
  [ "$code" = 200 ] && [ "$(pj 'd["enabled"]')" = True ] && [ "$(pj 'd["default_share"]')" = False ] && [ "$(pj 'len(d["providers"])')" = 16 ] && [ "$(pj '[p["id"] for p in d["providers"] if p["enabled"] and p["id"] != "mock"]')" = '[]' ] && [ "$(pj '"mock" in [p["id"] for p in d["providers"]]')" = True ] && [ "$(pj 'len(d["types"])')" = 13 ]
}
check 'GET /api/ioc-tracker reports the settings, the supported types and the registered providers (fifteen real ones, all off, and the e2e-only mock)' chk_summary

if validate_config; then pass 'the config file the suite wrote still validates (e2e build)'; else fail 'the config file the suite wrote still validates (e2e build)'; redact <"$scratch/validate.log" | head -n 10; fi

if [ -n "${IOC_E2E_SKIP_NEG:-}" ]; then echo "negative proofs skipped (IOC_E2E_SKIP_NEG is set; a full run never sets it)"; [ "$failed" -eq 0 ]; exit; fi

# ── Negative proofs: the same checks against deliberately broken builds ───
new_session() {
  TT_UI_SESSION=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
  export TT_UI_SESSION
  sql "INSERT INTO tt.sessions (id_hash, user_id, expires_at, reauth_at) SELECT sha256(convert_to('$TT_UI_SESSION', 'UTF8')), id, now() + interval '3 hours', now() FROM tt.users WHERE username='e2e'" >/dev/null
}
swap_break() { # FAULTS: web and the worker on the broken image with the faults switched on
  new_session
  export TT_SRC_IMAGE="$project-broken:local" TT_E2E_BREAK="$1"
  if ! { "${compose[@]}" up -d --no-deps --force-recreate web worker && "$repo_root/scripts/unlock.sh"; } >"$scratch/swap.log" 2>&1; then
    fail "start the broken build ($1)"; redact <"$scratch/swap.log" | tail -n 20; return 1
  fi
  if ! poll 90 all_healthy; then fail "the broken build ($1) did not become healthy"; return 1; fi
  poll 20 check_session || { fail "the broken build ($1) rejected the seeded session"; return 1; }
  CSRF=$(csrf_token)
  poll 60 bash -c 'docker logs "$0" 2>&1 | grep -q "ioc tracker started"' "$(cid worker)" || { fail "the broken worker ($1) did not start"; return 1; }
}
swap_normal() {
  unset TT_SRC_IMAGE TT_E2E_BREAK
  new_session
  "${compose[@]}" up -d --no-deps --force-recreate web worker >"$scratch/swap.log" 2>&1 && "$repo_root/scripts/unlock.sh" >>"$scratch/swap.log" 2>&1
  poll 90 all_healthy
  CSRF=$(csrf_token)
}
# expect_leak FAULTS LABEL SCENARIO LEAK-CHECK: the broken build must show the forbidden behaviour.
expect_leak() {
  local faults=$1 label=$2 scenario=$3 leak=$4
  neg_ran=$((neg_ran + 1))
  last=
  if ! swap_break "$faults"; then return; fi
  "$scenario"
  if "$leak"; then pass "negative: $label"; else fail "negative: $label (the broken build did not do the forbidden thing)"; fi
  T_ENABLED=true T_MAX=5000 P_ENABLED=false P_CAP=1000 SRC_ON=false
  apply_config
}
echo "negative: building the deliberately broken image"
if docker build -q --build-arg GO_TAGS="e2e brokensrc brokenext" -t "$project-broken:local" "$repo_root" >"$scratch/nb.log" 2>&1; then pass 'build the deliberately broken image'; else fail 'build the deliberately broken image'; redact <"$scratch/nb.log" | tail -n 20; exit 1; fi

scn_noshare_broken() {
  avoid_midnight
  reset_state
  T_ENABLED=true P_ENABLED=true P_CAP=1000 SRC_ON=false
  apply_config
  settle
  track quiet-host.net false
  A=$iid
  sleep 9
  share_calls_a=$(fx_ioc_for quiet-host.net)
}
scn_stalebatch_broken() {
  avoid_midnight
  reset_state
  T_ENABLED=true P_ENABLED=true P_CAP=1000 SRC_ON=false
  apply_config
  settle
  scn_stale_batch
}
leak_stalebatch() { last="requests naming stale-host.net, unshared during the pass, with the re-check removed: $stale_calls"; [ "$stale_calls" -ge 1 ]; }
scn_private_broken() {
  reset_state
  T_ENABLED=true P_ENABLED=false
  apply_config
  settle
  req_raw POST ioc-tracker/preview "$scratch/excerpt.json"
  priv_rows=$(python3 -c 'import json,sys; print(" ".join(r["value"] for r in json.load(open(sys.argv[1]))["rows"]))' "$scratch/resp.json")
  req POST ioc-tracker/iocs '{"value":"10.0.0.1"}'
  priv_single=$code
}
leak_private() { last="preview rows: $priv_rows; single submit of 10.0.0.1: $priv_single"; grep -Eq '192\.168\.1\.20|10\.0\.0\.5|127\.0\.0\.1|169\.254' <<<"$priv_rows" && [ "$priv_single" = 201 ]; }
scn_cap_broken() {
  avoid_midnight
  scn_cap
}
leak_cap() { last="requests $cap_calls with a cap of 3"; [ "$cap_calls" -gt 3 ]; }
scn_dedupe_broken() {
  scn_feed
}
scn_errtext_broken() {
  avoid_midnight
  reset_state
  T_ENABLED=true P_ENABLED=true P_CAP=1000 SRC_ON=false
  apply_config
  settle
  scn_hostile
}
expect_leak ioc-noshare 'with the share check removed an indicator that is not shared is looked up' scn_noshare_broken leak_noshare
expect_leak 'private-ip,ioc-private' 'with the private-address filters removed a paste previews and a submit tracks private addresses' scn_private_broken leak_private
expect_leak ioc-noreserve 'with the reserve skipped a daily cap of 3 lets more than 3 requests go out' scn_cap_broken leak_cap
expect_leak ioc-nodedupe 'with the dedupe removed one item creates many hits for one indicator' scn_dedupe_broken leak_dedupe
expect_leak ioc-norecheck 'with the check before each request removed an indicator unshared during the pass is still looked up' scn_stalebatch_broken leak_stalebatch
expect_leak ioc-errtext 'with the error text kept a failed lookup stores the words the server sent' scn_errtext_broken leak_errtext
printf 'negative proofs executed: %s (expected %s)\n' "$neg_ran" "$neg_expected"
if [ "$neg_ran" -eq "$neg_expected" ]; then pass "every negative proof ran ($neg_ran of $neg_expected)"; else fail "negative proofs executed: $neg_ran, expected $neg_expected"; fi
swap_normal || fail 'restart the real build'

[ "$failed" -eq 0 ]
