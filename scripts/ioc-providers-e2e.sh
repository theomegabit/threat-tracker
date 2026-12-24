#!/usr/bin/env bash
# End-to-end proof for the IOC lookup providers (design §8.6, §10.1, §12.4;
# card #35): `make ioc-providers-e2e`.
#
# Against the real Compose stack (e2e build). All fifteen providers are fake
# hosts of one fixture (wildcard DNS on a public-range address, plain http,
# reached only through the egress proxy) that answers in each provider's
# documented shape, so the suite needs no internet and no key: the keys are made
# up for the run, one of them pasted through the seal API (re-authentication)
# and the rest plain secret files.
#
# Proven: off, not shared, tracker off or a keyed provider without its key makes
# zero calls (fixture and proxy log); each key reaches only its own host, in
# that provider's header or query value; only the documented read endpoints are
# asked; each answer maps to the documented result; "nothing known" is a
# successful unknown; redirects are not followed; oversized, garbage and refused
# answers store a fixed category and nothing else; hostile text is stored as
# text and non-https links are dropped; a Shodan request that fails on the
# network stores and logs no key; the daily cap and per-minute limit stop calls;
# every supported type and hostile values stay on each provider's own path; an
# answer that echoes the key is kept nowhere; a provider switched off during a
# pass is not asked again;
# the Test button makes one counted lookup through the worker; the settings and
# indicator pages in a real browser; no key in a log, the database, the audit
# log, the config file or what the API answers.
#
# Isolation: one unique Compose project and one free loopback port per run; the
# suite only touches containers, networks, volumes and images of its own project
# and cleans them up on exit, abort or failure. No key or token is printed, and
# every log shown goes through redact().
#
# Negative proofs: one image is built with the e2e and brokensrc tags; seven
# faults are switched on one at a time (TT_E2E_BREAK) and the matching check
# must show the forbidden behaviour each time. A full run must execute all seven
# (it counts them). IOC_PROVIDERS_E2E_SKIP_NEG skips them (quick local runs).
#
# Needs bash, Docker with Compose, Go, Node/npm, Python 3, curl, openssl.
# TT_UI_BROWSER_DOCKER=1 uses a disposable pinned Chromium container instead of
# a native one.
set -uo pipefail
repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-iocprov-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-iocprov-e2e.XXXXXX") || exit 1
# shellcheck source=e2e-common.sh
. "$repo_root/scripts/e2e-common.sh"
export BUILDX_CONFIG="$scratch/buildx"
stack_up=0
neg_ran=0
neg_expected=7 # the number of expect_leak calls below; update it with the list
browser_container="$project-browser"
images=("$project:local" "$project-postgres:local" "$project-smokescreen:local" "$project-broken:local")
scale=60 # a re-check interval runs this many times faster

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

for tool in docker python3 curl openssl node npm go; do
  command -v "$tool" >/dev/null 2>&1 || { fail "$tool is required"; exit 1; }
done
timeout_bin=$(command -v timeout || true)
${timeout_bin:+"$timeout_bin" 20} docker version >/dev/null 2>&1 || { fail 'the Docker daemon answers'; exit 1; }

# ── Setup ─────────────────────────────────────────────────────────────────

pub_prefix=$(pick_prefix 11) || { fail 'find a free public-range test subnet'; exit 1; }
pub_ip="$pub_prefix.10"
pass "test subnet chosen (public-range $pub_prefix.0/24)"
TT_PORT=$(free_port) || exit 1
ctl_port=$(free_port) || exit 1

cat >"$scratch/compose.iocprov.yaml" <<YAML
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
    build:
      args:
        CHECK_TAGS: e2e
    dns: [$pub_ip]
    networks:
      pub: {}
  fixture:
    image: $project:local
    command: ["iocproviders-fixture", "$pub_ip"]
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
export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="$repo_root/compose.yaml:$scratch/compose.iocprov.yaml"
compose=(docker compose -p "$project" --project-directory "$repo_root" -f "$repo_root/compose.yaml" -f "$scratch/compose.iocprov.yaml")
printf 'server:\n  bind_addr: 127.0.0.1\n  hostname: localhost\n  port: %s\n' "$TT_PORT" >"$TT_CONFIG"
if (umask 077 && env TT_SECRETS_PROVIDER=file "$repo_root/scripts/init.sh" >"$scratch/init.log" 2>&1); then pass 'generate isolated startup secrets'; else fail 'generate isolated startup secrets'; redact <"$scratch/init.log" | tail -n 20; exit 1; fi
chmod -R a+rwX "$scratch/config"
cp "$TT_CONFIG" "$scratch/init.yaml"
if grep -Eq '^ioc_tracker:' "$scratch/init.yaml"; then fail 'the base config must not set ioc_tracker (the suite appends it)'; exit 1; fi

# The providers, their key field and the prefix the fixture knows the key by.
# VirusTotal's key is pasted through the seal API; the others are secret files.
all_providers='threatfox urlhaus malwarebazaar otx greynoise abuseipdb shodan_internetdb shodan virustotal urlscan crtsh rdap hibp pulsedive hybrid_analysis'
key_prefix() {
  case "$1" in
    threatfox) echo TF ;; urlhaus) echo UH ;; malwarebazaar) echo MB ;; otx) echo OT ;; greynoise) echo GN ;;
    abuseipdb) echo AB ;; shodan) echo SH ;; virustotal) echo VT ;; urlscan) echo US ;; hibp) echo HB ;;
    pulsedive) echo PD ;; hybrid_analysis) echo HY ;; *) echo '' ;;
  esac
}
key_field() { case "$1" in threatfox | urlhaus | malwarebazaar) echo auth_key ;; *) echo api_key ;; esac; }
: >"$scratch/keys" # every key of the run, for the scan at the end; never shown
: >"$scratch/fxkeys" # "PREFIX key" lines: the fixture accepts only a whole key
for p in $all_providers; do
  pre=$(key_prefix "$p")
  [ -n "$pre" ] || continue
  k="${pre}KEY-$(openssl rand -hex 16)"
  printf '%s\n' "$k" >>"$scratch/keys"
  printf '%s %s\n' "$pre" "$k" >>"$scratch/fxkeys"
  if [ "$p" = virustotal ]; then vt_key=$k; else
    printf '%s' "$k" >"$scratch/secrets/ioc_$p"
    chmod 0600 "$scratch/secrets/ioc_$p"
  fi
done

# The settings apply_config writes. ON: the providers switched on ("all" or a
# list). NOKEY: providers whose key reference is left out.
T_ON=true ON='' NOKEY=virustotal VT_REF='' CAP_TF=500 MIN_VT=4 MIN_HIBP=10
is_on() { [ "$ON" = all ] || [[ " $ON " == *" $1 "* ]]; }
apply_config() {
  local p on cap
  {
    cat "$scratch/init.yaml"
    printf 'ioc_tracker:\n  enabled: %s\n  default_recheck: 24h\n  default_share: false\n  max_tracked: 5000\n  providers:\n' "$T_ON"
    for p in $all_providers; do
      on=false cap=500
      if is_on "$p"; then on=true; fi
      if [ "$p" = threatfox ]; then cap=$CAP_TF; fi
      printf '    %s:\n      enabled: %s\n      daily_cap: %s\n' "$p" "$on" "$cap"
      if [ "$p" = virustotal ]; then printf '      per_minute: %s\n' "$MIN_VT"; fi
      if [ "$p" = hibp ]; then printf '      per_minute: %s\n' "$MIN_HIBP"; fi
      if [ -n "$(key_prefix "$p")" ] && [[ " $NOKEY " != *" $p "* ]]; then
        if [ "$p" = virustotal ]; then
          if [ -n "$VT_REF" ]; then printf '      api_key: "%s"\n' "$VT_REF"; fi
        else
          printf '      %s: file:///run/secrets/ioc_%s\n' "$(key_field "$p")" "$p"
        fi
      fi
    done
  } >"$scratch/config/.new" && chmod 0644 "$scratch/config/.new" && mv "$scratch/config/.new" "$TT_CONFIG"
}
# The first config names every secret file (every provider off), so unlock
# delivers all keys.
NOKEY=virustotal
apply_config
validate_config() { (cd "$repo_root" && go run -tags e2e ./cmd/threattracker config validate >/dev/null 2>"$scratch/validate.log"); }
if validate_config; then pass 'the starting config is valid'; else fail 'the starting config is valid'; redact <"$scratch/validate.log" | head -n 10; exit 1; fi

stack_up=1
echo "build: image, postgres and proxy (several minutes the first time)"
if "${compose[@]}" build >"$scratch/build.log" 2>&1; then pass 'build the e2e-tagged image and the proxy'; else fail 'build the e2e-tagged image and the proxy'; redact <"$scratch/build.log" | tail -n 40; exit 1; fi
if "$repo_root/scripts/unlock.sh" >"$scratch/unlock.log" 2>&1; then pass 'start and unlock the stack'; else fail 'start and unlock the stack'; redact <"$scratch/unlock.log" | tail -n 40; "${compose[@]}" logs --no-color --tail=40 2>&1 | redact; exit 1; fi
if "${compose[@]}" up -d --no-deps fixture >"$scratch/fixture.log" 2>&1; then pass 'start the fixture (all lookup providers and DNS on a public-range address)'; else fail 'start the fixture'; redact <"$scratch/fixture.log"; exit 1; fi

cid() { "${compose[@]}" ps -aq "$1" 2>/dev/null | head -n 1; }
all_healthy() { for s in web worker postgres egress-proxy; do [ "$(health_of "$(cid "$s")")" = healthy ] || return 1; done; }
if poll 90 all_healthy; then pass 'web, worker, egress-proxy and postgres healthy'; else fail 'web, worker, egress-proxy and postgres healthy'; "${compose[@]}" ps; "${compose[@]}" logs --no-color --tail=40 2>&1 | redact; exit 1; fi
postgres_id=$(cid postgres)
if poll 60 bash -c 'docker logs "$0" 2>&1 | grep -q "egress policy loaded"' "$(cid egress-proxy)"; then pass 'egress-proxy loaded its first policy'; else fail 'egress-proxy loaded its first policy'; exit 1; fi
ctl() { curl -s --noproxy '*' --max-time 5 "$@"; }
if poll 30 bash -c "curl -s --noproxy '*' --max-time 3 http://127.0.0.1:$ctl_port/ctl/ping | grep -q pong"; then pass 'fixture control port answers'; else fail 'fixture control port answers'; exit 1; fi
if poll 60 bash -c 'docker logs "$0" 2>&1 | grep -q "ioc tracker started"' "$(cid worker)"; then pass 'the worker started the IOC Tracker'; else fail 'the worker started the IOC Tracker'; exit 1; fi
if [ "$(ctl --data-binary "@$scratch/fxkeys" "http://127.0.0.1:$ctl_port/ctl/keys")" = 'ok 12' ]; then pass 'the fixture accepts each provider only with its whole key'; else fail 'give the fixture the keys'; exit 1; fi

# ── Helpers ───────────────────────────────────────────────────────────────

# The fixture's log: ms, host, method, status, keys, target, body (tabs).
fx_log() { ctl "http://127.0.0.1:$ctl_port/ctl/log"; }
fx_count() { fx_log | grep -c . || true; }
fx_host() { fx_log | awk -F'\t' -v h="$1" '$2 == h' | wc -l | tr -d ' '; }
fx_ctl() { ctl "http://127.0.0.1:$ctl_port/ctl/$1" >/dev/null; }
mode() { fx_ctl "mode?v=$1"; }
proxy_hits() { docker logs "$(cid egress-proxy)" 2>&1 | grep -cE '(threatfox|urlhaus|bazaar|otx|greynoise|abuseipdb|internetdb|shodan|virustotal|urlscan|crtsh|rdap|hibp|pulsedive|hybrid|leak|plain)\.test' || true; }

TT_UI_SESSION=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
sql "INSERT INTO tt.users (username, auth_mode) VALUES ('e2e', 'passkey-only');
INSERT INTO tt.webauthn_credentials (user_id, credential_id, public_key) SELECT id, '\\x0102030405', '\\x00' FROM tt.users WHERE username='e2e';
INSERT INTO tt.sessions (id_hash, user_id, expires_at, reauth_at) SELECT sha256(convert_to('$TT_UI_SESSION', 'UTF8')), id, now() + interval '3 hours', now() FROM tt.users WHERE username='e2e'" >/dev/null
export TT_UI_SESSION
# web decided at start-up that no account exists (first-run setup); restart it
# (and unlock again, a restarted web is locked) so it sees the seeded account.
if ! { "${compose[@]}" restart web && "$repo_root/scripts/unlock.sh"; } >"$scratch/restart.log" 2>&1; then fail 'restart web to see the seeded account'; redact <"$scratch/restart.log" | tail -n 20; exit 1; fi
poll 60 all_healthy || { fail 'web healthy after the restart'; exit 1; }
export TT_UI_URL="https://localhost:$TT_PORT" TT_UI_CONFIG="$TT_CONFIG" TT_UI_POSTGRES="$postgres_id"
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
file_hash() { openssl dgst -sha256 "$TT_CONFIG" | sed 's/^.*= //'; }
# settle: web and the worker have read the file as it is now (the watcher polls every 2 s).
web_hash_is() { req GET ioc-tracker/providers && [ "$(resp_get hash)" = "$1" ]; }
settle() { poll 30 web_hash_is "$(file_hash)" || true; sleep 4; }
# reset_state: every provider off, nothing tracked, a clean fixture.
reset_state() {
  T_ON=true ON='' NOKEY='' CAP_TF=500 MIN_VT=4 MIN_HIBP=10
  apply_config
  settle
  sql 'TRUNCATE tt.tracked_iocs, tt.integration_state, tt.integration_test_requests CASCADE' >/dev/null
  fx_ctl reset
}
# track VALUE SHARE
track() { req POST ioc-tracker/iocs "{\"value\":\"$1\",\"share\":$2}"; [ "$code" = 200 ] || [ "$code" = 201 ]; }
ioc_id() { sql "SELECT id FROM tt.tracked_iocs WHERE value_norm = '$1'"; }
lookups() { sql 'SELECT count(*) FROM tt.ioc_lookups'; }
lookups_ge() { [ "$(lookups)" -ge "$1" ] 2>/dev/null; }
sha=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
dropper='https://dropper-host.net/stage2.bin'
# The set every provider and type is exercised with: 44 provider and indicator
# pairs, 43 requests (RDAP has only an http server for .net, so it asks nothing).
track_all() { # SHARE
  local v
  for v in 45.9.148.10 shady-host.com "$dropper" "$sha" analyst@phish-mail.com AS15169 plain-host.net; do
    track "$v" "$1" || { fail "track an indicator ($code)"; return 1; }
  done
}
ips() { local i; for i in $(seq 21 28); do track "45.9.148.$i" true || return 1; done; }
pairs=44
requests=43
# Wait out the last two minutes before UTC midnight: the cap counts UTC days.
avoid_midnight() {
  local left
  left=$((86400 - $(date -u +%s) % 86400))
  if [ "$left" -lt 150 ]; then echo "waiting $((left + 5)) s for UTC midnight to pass"; sleep $((left + 5)); fi
}

# ── The browser ───────────────────────────────────────────────────────────
if (cd "$repo_root/web" && npm ci) >"$scratch/playwright-install.log" 2>&1; then pass 'install pinned Playwright'; else fail 'install pinned Playwright'; exit 1; fi
if [ "${TT_UI_BROWSER_DOCKER:-0}" = 1 ]; then
  browser_image='mcr.microsoft.com/playwright:v1.66.0-noble@sha256:34fd38488e4367bb217f88795119f8f07eb2822ee8684d7f24d3430945319bbe'
  if ! docker run -d --name "$browser_container" -p 127.0.0.1::3000 --shm-size=1g \
    -v "$repo_root/web/node_modules:/deps/node_modules:ro" "$browser_image" \
    node /deps/node_modules/playwright/cli.js run-server --host 0.0.0.0 --port 3000 >"$scratch/browser-container.log" 2>&1; then fail 'start pinned Docker Chromium'; exit 1; fi
  browser_port=$(docker port "$browser_container" 3000/tcp)
  export TT_PLAYWRIGHT_WS="ws://127.0.0.1:${browser_port##*:}/"
  listening() { docker logs "$browser_container" 2>/dev/null | grep 'Listening on' >/dev/null; }
  if poll 30 listening; then pass 'pinned Docker Chromium ready'; else fail 'pinned Docker Chromium ready'; exit 1; fi
else
  if (cd "$repo_root/web" && npx playwright install chromium --only-shell) >"$scratch/chromium-install.log" 2>&1; then pass 'pinned native Chromium ready'; else fail 'pinned native Chromium ready'; tail -n 5 "$scratch/chromium-install.log"; exit 1; fi
fi
browser() { # the browser proof; TT_IOC_ID, or TT_IOC_ECHO_ID for the echoed-key page
  status_browser=0
  (cd "$repo_root/web" && npx playwright test --config e2e/ioc-providers.config.ts) >"$scratch/browser.log" 2>&1 || status_browser=1
  while IFS= read -r line; do
    case "$line" in
      PASS\ *) pass "${line#PASS }" ;;
      FAIL\ *) fail "${line#FAIL }" ;;
      "     "*) printf '%s\n' "$line" | redact ;;
    esac
  done <"$scratch/browser.log"
  if [ "$status_browser" -ne 0 ] && ! grep -q '^FAIL ' "$scratch/browser.log"; then fail 'browser proof runner'; redact <"$scratch/browser.log" | tail -n 30; fi
}

# ── Saving a key: re-authentication, and a keyed provider needs one ───────
avoid_midnight
reset_state
NOKEY=virustotal
apply_config
settle
chk_enable_keyless() {
  req PUT ioc-tracker/providers/virustotal "{\"base\":\"$(file_hash)\",\"enabled\":true}"
  last="status $code: $(resp_get error)"
  [ "$code" = 400 ] && [[ $(resp_get error) == *'api_key is not set'* ]]
}
check 'a keyed provider cannot be turned on without its key (400, the message names the field)' chk_enable_keyless
TT_STALE=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
sql "INSERT INTO tt.sessions (id_hash, user_id, expires_at, reauth_at) SELECT sha256(convert_to('$TT_STALE', 'UTF8')), id, now() + interval '3 hours', now() - interval '1 hour' FROM tt.users WHERE username='e2e'" >/dev/null
printf '{"path":"ioc_tracker.providers.virustotal.api_key","value":"%s"}' "$vt_key" >"$scratch/seal.json"
chk_seal_stale() {
  local fresh=$TT_UI_SESSION fresh_csrf=$CSRF
  TT_UI_SESSION=$TT_STALE
  CSRF=$(csrf_token)
  req POST secrets/seal "@$scratch/seal.json"
  TT_UI_SESSION=$fresh CSRF=$fresh_csrf
  last="status $code"
  [ "$code" = 403 ] && ! grep -q 'sealed:v1:' "$TT_CONFIG"
}
check 'storing a provider key without a fresh re-authentication is refused (403) and writes nothing' chk_seal_stale
chk_seal() {
  req POST secrets/seal "@$scratch/seal.json"
  VT_REF=$(grep -oE 'sealed:v1:[A-Za-z0-9+/=_-]+' "$TT_CONFIG" | head -n 1)
  last="status $code"
  [ "$code" = 200 ] && [ -n "$VT_REF" ] && ! grep -qF -- "$vt_key" "$TT_CONFIG" && ! grep -qF -- "$vt_key" "$scratch/resp.json"
}
check 'with it, the key is stored sealed in the config file and the answer holds no value' chk_seal
rm -f "$scratch/seal.json"

# ── Nothing is sent: off, not shared, tracker off, no key ─────────────────
reset_state
track_all true
sleep 9
off_calls=$(fx_count)
off_proxy=$(proxy_hits)
chk_off() { last="fixture requests $off_calls; proxy log lines naming a provider $off_proxy; lookups $(lookups)"; [ "$off_calls" = 0 ] && [ "$off_proxy" = 0 ] && [ "$(lookups)" = 0 ]; }
check 'every provider off (keys saved, shared indicators waiting): zero requests in the fixture and the proxy log' chk_off
scn_unshared() {
  reset_state
  track_all false
  ON=all
  apply_config
  sleep 12
  un_calls=$(fx_count)
}
scn_unshared
chk_unshared() { last="requests $un_calls; proxy lines $(proxy_hits); lookups $(lookups)"; [ "$un_calls" = 0 ] && [ "$(proxy_hits)" = 0 ] && [ "$(lookups)" = 0 ]; }
check 'every provider on but nothing shared: zero requests in the fixture and the proxy log' chk_unshared
leak_unshared() { last="requests about unshared indicators: $un_calls"; [ "$un_calls" -ge 1 ]; }
reset_state
track_all true
T_ON=false ON=all
apply_config
sleep 10
chk_tracker_off() { last="requests $(fx_count)"; [ "$(fx_count)" = 0 ]; }
check 'the tracker switched off: zero requests' chk_tracker_off
reset_state
track_all true
ON=greynoise NOKEY=greynoise
apply_config
sleep 9
chk_nokey() { req GET ioc-tracker/providers; last="requests $(fx_count); providers API $code"; [ "$(fx_count)" = 0 ] && [ "$code" = 409 ]; }
check 'a keyed provider on without its key (a hand edit the validator refuses): zero requests' chk_nokey

# ── Every provider: documented requests and results, keys to their host ───
run_all() { # MODE: all providers on, the fixture answering in MODE
  reset_state
  track_all true
  mode "$1"
  ON=all MIN_VT=0
  apply_config
  poll 60 lookups_ge "$pairs" || true
  sleep 3
}
run_all normal
fx_log >"$scratch/fx.normal"
chk_keys() {
  local out
  out=$(python3 - "$scratch/fx.normal" "$requests" <<'PY'
import sys
want = {"threatfox": "header.Auth-Key:TF", "urlhaus": "header.Auth-Key:UH", "bazaar": "header.Auth-Key:MB", "otx": "header.X-Otx-Api-Key:OT",
    "greynoise": "header.Key:GN", "abuseipdb": "header.Key:AB", "internetdb": "-", "shodan": "query.key:SH", "virustotal": "header.X-Apikey:VT",
    "urlscan": "header.Api-Key:US", "crtsh": "-", "rdap": "-", "hibp": "header.Hibp-Api-Key:HB", "pulsedive": "query.key:PD", "hybrid": "header.Api-Key:HY"}
rows = [l.split("\t") for l in open(sys.argv[1]).read().splitlines() if l]
bad = [f"{r[1]} {r[3]} {r[4]}" for r in rows if r[3] != "200" or want.get(r[1].removesuffix(".test")) != r[4]]
missing = sorted(set(want) - {r[1].removesuffix(".test") for r in rows})
print(f"requests {len(rows)}; wrong {bad[:5]}; hosts never asked {missing}")
sys.exit(0 if len(rows) == int(sys.argv[2]) and not bad and not missing else 1)
PY
  ) || { last=$out; return 1; }
}
check "all fifteen providers, every supported type: $requests requests, each host got only its own key, in its own header or query value (and no key where it takes none)" chk_keys
chk_shapes() {
  local out
  out=$(python3 - "$scratch/fx.normal" <<'PY'
import re, sys
S = r"[^/?]+"
allowed = [r"POST threatfox /api/v1/", r"POST urlhaus /v1/(url|host)/", r"POST bazaar /api/v1/",
    rf"GET otx /api/v1/indicators/(IPv4|domain|url|file)/{S}/general", r"GET otx /api/v1/search/pulses\?limit=10&q=.+",
    rf"GET greynoise /v3/community/{S}", r"GET abuseipdb /api/v2/check\?ipAddress=.+&maxAgeInDays=90", rf"GET internetdb /{S}",
    rf"GET shodan /shodan/host/{S}\?key=KEY&minify=true", rf"GET shodan /dns/domain/{S}\?key=KEY",
    rf"GET virustotal /api/v3/(ip_addresses|domains|urls|files)/{S}", r"GET urlscan /api/v1/search\?q=.+&size=20",
    r"GET crtsh /\?deduplicate=Y&output=json&q=.+", rf"GET rdap /(ip|domain|autnum)/{S}",
    rf"GET hibp /api/v3/breachedaccount/{S}\?truncateResponse=false", r"GET pulsedive /api/info.php\?indicator=.+&key=KEY",
    r"GET hybrid /api/v2/search/hash\?hash=.+"]
rows = [l.split("\t") for l in open(sys.argv[1]).read().splitlines() if l]
lines = [f"{r[2]} {r[1].removesuffix('.test')} {r[5]}" for r in rows]
bad = [l for l in lines if not any(re.fullmatch(a, l) for a in allowed)]
bodies = sorted({r[1].removesuffix('.test') + " " + re.sub(r'(search_term"?[:=]"?|hash"?[:=]"?|url=|host=)[^"&,}]+', r'\1X', r[6]) for r in rows if r[2] == "POST"})
import base64
vt = base64.urlsafe_b64encode(b"https://dropper-host.net/stage2.bin").decode().rstrip("=")
ok_vt = f"GET virustotal /api/v3/urls/{vt}" in lines
ok_bad = not any(re.search(r"(?i)download|submit|/scan", l) for l in lines)
ok_bodies = all(re.search(r'"query":"search_(ioc|hash)"', b) for b in bodies if b.startswith("threatfox")) and all("query=get_info" in b for b in bodies if b.startswith("bazaar"))
print(f"unexpected {bad[:4]}; VirusTotal URL id {ok_vt}; bodies {bodies[:8]}")
sys.exit(0 if not bad and ok_vt and ok_bad and ok_bodies else 1)
PY
  ) || { last=$out; return 1; }
}
check 'only the documented read endpoints are asked (no submission, scan or download), a URL goes to VirusTotal as its unpadded base64url' chk_shapes
dump_lookups() {
  sql "SELECT coalesce(json_agg(json_build_object('provider', l.provider, 'type', t.type, 'value', t.value_norm, 'verdict', l.verdict, 'score', l.score,
    'error', l.error, 'summary', l.summary_json, 'raw', coalesce(length(l.raw_json::text), 0))), '[]') FROM tt.ioc_lookups l JOIN tt.tracked_iocs t ON t.id = l.tracked_ioc_id" >"$scratch/lookups.json"
}
dump_lookups
chk_mapping() {
  local out
  out=$(python3 - "$scratch/lookups.json" <<'PY'
import json, sys
rows = json.load(open(sys.argv[1]))
S = "1" * 64
def expect(p, typ, value):
    if p == "threatfox": return "malicious", 75, {"FixtureRAT", "botnet_cc", "fx-tf"}, "https://threatfox.abuse.ch/ioc/41/"
    if p == "urlhaus" and typ == "url": return "malicious", None, {"fx-uh", "FixtureBot", "online", "malware_download"}, "https://urlhaus.abuse.ch/url/7/"
    if p == "urlhaus": return "suspicious", 1, {"fx-uh", "malware_download"}, "https://urlhaus.abuse.ch/host/fx/"
    if p == "malwarebazaar": return "malicious", None, {"FixtureLoader", "exe", "fx-mb"}, f"https://bazaar.abuse.ch/sample/{S}/"
    if p == "otx": return ("unknown" if typ == "email" else "suspicious"), 2, {"fx-otx"}, "https://otx.alienvault.com/"
    if p == "greynoise": return "malicious", None, {"noise"}, "https://viz.greynoise.io/ip/" + value
    if p == "abuseipdb": return "malicious", 90, {"Data Center", "Fixture ISP", "reports:12", "tor"}, "https://www.abuseipdb.com/check/"
    if p == "shodan_internetdb": return "suspicious", None, {"c2", "fx-idb", "port:22", "port:443", "CVE-2024-0001"}, "https://www.shodan.io/host/"
    if p == "shodan" and typ == "domain": return "unknown", None, set(), "https://www.shodan.io/domain/"
    if p == "shodan": return "unknown", None, {"Fixture Org", "port:80"}, "https://www.shodan.io/host/"
    if p == "virustotal": return "malicious", 5, {"fx-vt", "trojan.fixture"}, "https://www.virustotal.com/gui/"
    if p == "urlscan": return "malicious", 1, {"fx-us"}, "https://urlscan.io/search/"
    if p == "crtsh": return "unknown", 1, set(), "https://crt.sh/?q="
    if p == "rdap" and value == "plain-host.net": return "unknown", None, {"no RDAP server"}, ""
    if p == "rdap" and typ == "domain": return "unknown", None, {"active", "registrar: Fixture Registrar"}, "https://rdap.test/domain/"
    if p == "rdap" and typ == "asn": return "unknown", None, {"FX-AS"}, "https://rdap.test/autnum/15169"
    if p == "rdap": return "unknown", None, {"FX-NET", "US"}, "https://rdap.test/ip/"
    if p == "hibp": return "unknown", 1, {"FixtureBreach"}, "https://haveibeenpwned.com/"
    if p == "pulsedive": return "malicious", None, {"risk:high", "FixtureThreat", "fx factor"}, "https://pulsedive.com/indicator/?iid=99"
    if p == "hybrid_analysis": return "malicious", 1, {"Windows 11 64 bit"}, f"https://hybrid-analysis.com/sample/{S}"
bad = []
for r in rows:
    verdict, score, tags, link = expect(r["provider"], r["type"], r["value"])
    s = r["summary"] or {}
    got = (r["verdict"], None if r["score"] is None else float(r["score"]), set(s.get("tags") or []), s.get("link", ""))
    if r["error"] or got[0] != verdict or got[1] != score or got[2] != tags or not got[3].startswith(link) or r["raw"] > 65536:
        bad.append(f'{r["provider"]}/{r["type"]}: {r["error"] or got}')
names = {(r["provider"], r["type"]) for r in rows}
print(f"rows {len(rows)}, provider and type pairs {len(names)}; wrong {bad[:4]}")
sys.exit(0 if len(rows) == 44 and not bad else 1)
PY
  ) || { last=$out; return 1; }
}
check "each provider's answer maps to the documented verdict, score, tags and its own https page ($pairs results, raw answer at most 64 KiB); RDAP skips a server without https" chk_mapping
chk_related() {
  local n
  n=$(sql "SELECT count(*) FROM tt.ioc_lookups WHERE (provider = 'crtsh' AND summary_json->'related' ? 'www.shady-host.com')
    OR (provider = 'shodan' AND summary_json->'related' ? 'www.shady-host.com') OR (provider = 'rdap' AND summary_json->'related' ? 'ns1.fx-dns.net')
    OR (provider = 'abuseipdb' AND summary_json->'related' ? 'h1.fx-isp.net') OR (provider = 'urlscan' AND summary_json->'related' ? 'fx-page.net')")
  last="results with the expected related indicator: $n"
  [ "$n" -ge 7 ] && [ "$(sql "SELECT count(*) FROM tt.ioc_lookups WHERE summary_json->>'first_seen' IS NOT NULL")" -ge 15 ]
}
check 'related indicators and first and last seen are kept' chk_related

# ── Nothing known, redirects, refused, garbage and oversized answers ──────
# Every request-making pair fails or is unknown; RDAP's no-server pair is the
# one result that needs no request.
outcome() { # prints: results verdicts unknown errors quoting distinct-errors
  sql "SELECT count(*) || ' ' || count(verdict) || ' ' || count(*) FILTER (WHERE verdict = 'unknown') || ' ' || count(error) || ' ' ||
    count(*) FILTER (WHERE row_to_json(l)::text LIKE '%SERVER-SAID%') || ' ' || coalesce(string_agg(DISTINCT replace(error, ' ', '_'), ',' ORDER BY replace(error, ' ', '_')), '-') FROM tt.ioc_lookups l"
}
run_all notfound
o=$(outcome)
chk_notfound() { last="results verdicts unknown errors quoting: $o"; [ "$o" = "$pairs $pairs $pairs 0 0 -" ]; }
check 'every "nothing known" answer (404, no_result, empty) is a successful unknown' chk_notfound
run_all redirect
o=$(outcome) leaked=$(fx_host leak.test)
chk_redirect() { last="outcome $o; requests at the redirect target $leaked"; [ "$leaked" = 0 ] && [[ $o == "$pairs 1 1 $requests 0 "* ]]; }
check 'redirects are not followed (nothing reaches the target); each is a failed lookup' chk_redirect
run_all garbage
o=$(outcome)
chk_garbage() { last="outcome $o"; [ "$o" = "$pairs 1 1 $requests 0 parse:_the_answer_could_not_be_read" ]; }
check 'an answer that is not JSON stores a fixed category and nothing of the answer' chk_garbage
run_all huge
o=$(outcome)
# Over the fixture's plain http the proxy can end a cut-off answer cleanly, so
# now and then one reads as unreadable instead of failed; both are fixed texts
# and neither keeps anything of the answer.
chk_huge() {
  local other
  other=$(sql "SELECT count(*) FROM tt.ioc_lookups WHERE error NOT IN ('request: the lookup request failed', 'parse: the answer could not be read')")
  last="outcome $o; errors of another kind $other"
  [[ $o == "$pairs 1 1 $requests 0 "*'request:_the_lookup_request_failed' ]] && [ "$other" = 0 ]
}
check 'an answer over 1 MiB stores a fixed category and nothing of the answer' chk_huge
run_all unauth
o=$(outcome)
chk_unauth() { last="outcome $o"; [ "$o" = "$pairs 1 1 $requests 0 http_status:_HTTP_401" ]; }
check 'a 401 stores the status only' chk_unauth

# ── Every type each provider takes, and hostile values ────────────────────
# The hostile values go straight into the table: whatever the submit checks let
# through, a provider must send a value as one escaped segment or parameter of
# its own documented path.
run_all normal
dump_lookups
cp "$scratch/lookups.json" "$scratch/lookups.base.json"
reset_state
sha1=da39a3ee5e6b4b0d3255bfef95601890afd80709
sha512=$(printf 'fixture' | openssl dgst -sha512 | sed 's/^.*= //')
for v in 2a0b:f4c2::1 d41d8cd98f00b204e9800998ecf8427f "$sha1" "$sha512"; do
  track "$v" true || fail "track an indicator ($code)"
done
cat >"$scratch/hostile.sql" <<'SQL'
INSERT INTO tt.tracked_iocs (type, value_norm, share, added_by)
SELECT v.type, v.value, true, u.id FROM tt.users u, (VALUES
  ('url', $v$https://hostile-host.net/a/../b%2Fc/./d?x=1&key=zz#frag e "q" \r$v$),
  ('domain', $v$dot-host.com.$v$),
  ('domain', $v$x/../../admin?y=1&key=zz#z%2F w.com$v$),
  ('email', $v$a/../b?x=1#y%2F z@phish-mail.com$v$)) AS v(type, value)
 WHERE u.username = 'e2e'
SQL
sql "$(cat "$scratch/hostile.sql")" >"$scratch/hostile.log" 2>&1
sql "SELECT json_agg(value_norm) FROM tt.tracked_iocs" >"$scratch/values.json"
ON=all MIN_VT=0 MIN_HIBP=0
apply_config
# Wait until the lookups stop coming.
settled_lookups() { local a; a=$(lookups); sleep 4; [ "$a" -gt 0 ] && [ "$(lookups)" = "$a" ]; }
poll 20 settled_lookups || true
dump_lookups
fx_log >"$scratch/fx.hostile"
req GET ioc-tracker/providers
cp "$scratch/resp.json" "$scratch/providers.json"
chk_types() {
  local out
  out=$(python3 - "$scratch/providers.json" "$scratch/lookups.base.json" "$scratch/lookups.json" <<'PY'
import json, sys
want = {(p["id"], t) for p in json.load(open(sys.argv[1]))["providers"] for t in p["types"]}
rows = json.load(open(sys.argv[2])) + json.load(open(sys.argv[3]))
got = {(r["provider"], r["type"]) for r in rows}
bad = [f'{r["provider"]}/{r["type"]}: {r["error"]}' for r in rows if r["error"]]
print(f"supported pairs {len(want)}, looked up {len(got)}; missing {sorted(want - got)[:6]}; errors {bad[:4]}")
sys.exit(0 if want and want == got and not bad else 1)
PY
  ) || { last=$out; return 1; }
}
check 'every type each provider takes (IPv6, MD5, SHA-1 and SHA-512 included) has been looked up without an error' chk_types
# A file, not a here-document inside $(...): bash 3.2 loses backslashes there.
cat >"$scratch/hostile_values.py" <<'PY'
import base64, json, re, sys
from urllib.parse import parse_qs, parse_qsl, unquote, urlsplit
values = set(json.load(open(sys.argv[2])))
hostile = {v for v in values if any(c in v for c in "?# ") or v.endswith(".")}
S = r"([^/?#]+)"
# host: (method, path, the query names, where the indicator is)
shapes = {"threatfox": [("POST", r"/api/v1/", [], "json")], "urlhaus": [("POST", r"/v1/(?:url|host)/", [], "form")],
    "bazaar": [("POST", r"/api/v1/", [], "form")],
    "otx": [("GET", rf"/api/v1/indicators/(?:IPv4|IPv6|domain|url|file)/{S}/general", [], "path"), ("GET", r"/api/v1/search/pulses", ["limit", "q"], "q")],
    "greynoise": [("GET", rf"/v3/community/{S}", [], "path")], "abuseipdb": [("GET", r"/api/v2/check", ["ipAddress", "maxAgeInDays"], "ipAddress")],
    "internetdb": [("GET", rf"/{S}", [], "path")],
    "shodan": [("GET", rf"/shodan/host/{S}", ["key", "minify"], "path"), ("GET", rf"/dns/domain/{S}", ["key"], "path")],
    "virustotal": [("GET", rf"/api/v3/(?:ip_addresses|domains|urls|files)/{S}", [], "path")],
    "urlscan": [("GET", r"/api/v1/search", ["q", "size"], "urlscan")], "crtsh": [("GET", r"/", ["deduplicate", "output", "q"], "q")],
    "rdap": [("GET", rf"/(?:ip|domain|autnum)/{S}", [], "path")], "hibp": [("GET", rf"/api/v3/breachedaccount/{S}", ["truncateResponse"], "path")],
    "pulsedive": [("GET", r"/api/info.php", ["indicator", "key"], "indicator")], "hybrid": [("GET", r"/api/v2/search/hash", ["hash"], "hash")]}
def sent(host, method, target, body):
    u = urlsplit(target)
    names = sorted(k for k, _ in parse_qsl(u.query, keep_blank_values=True))
    for m, path, want, where in shapes[host]:
        hit = re.fullmatch(path, u.path)
        if m != method or not hit or names != want or u.fragment:
            continue
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if where == "path":
            v = unquote(hit.group(1))
            if host == "virustotal" and "/urls/" in u.path:
                v = base64.urlsafe_b64decode(v + "=" * (-len(v) % 4)).decode()
            return v
        if where == "json":
            d = json.loads(body)
            return d.get("search_term", d.get("hash"))
        if where == "form":
            d = {k: v[0] for k, v in parse_qs(body).items()}
            return d.get("url") or d.get("host") or d.get("hash")
        if where == "urlscan":
            term = r'"((?:[^"\\]|\\.)*)"'
            x = re.fullmatch(rf"(?:page\.domain|hash|ip):{term}|page\.url\.keyword:{term} OR task\.url\.keyword:{term}", q["q"])
            if not x or (x.group(1) is None and x.group(2) != x.group(3)):
                return None
            return re.sub(r"\\(.)", r"\1", x.group(1) if x.group(1) is not None else x.group(2))
        return q.get(where)
    return None
rows = [l.split("\t") for l in open(sys.argv[1]).read().splitlines() if l]
bad, carried = [], {}
for r in rows:
    host = r[1].removesuffix(".test")
    v = sent(host, r[2], r[5], r[6]) if host in shapes else None
    # ASNs go without their prefix.
    if r[3] != "200" or v is None or (v not in values and "AS" + v not in values):
        bad.append(f"{r[3]} {r[2]} {host} {r[5][:90]}")
    elif v in hostile:
        carried.setdefault(v, set()).add(host)
print(f"requests {len(rows)}; not on the provider's own path or not the value: {bad[:4]}; hosts per hostile value {[len(carried.get(v, ())) for v in sorted(hostile)]}")
sys.exit(0 if len(hostile) == 4 and not bad and all(carried.get(v) for v in hostile) else 1)
PY
chk_hostile_values() {
  local out
  out=$(python3 "$scratch/hostile_values.py" "$scratch/fx.hostile" "$scratch/values.json") || { last=$out; return 1; }
}
check 'hostile indicator values (?, #, /../, %2F, spaces, quotes, a trailing dot) reach only the provider own path, each as one escaped segment or parameter' chk_hostile_values

# ── Answers that echo the key ─────────────────────────────────────────────
echoed='answer: the answer contained the credential; nothing was kept'
scn_echo() {
  reset_state
  track 45.9.148.10 true
  track shady-host.com true
  mode echo
  ON=all MIN_VT=0
  apply_config
  poll 30 settled_lookups || true
  echo_keyed=$(sql "SELECT count(*) FROM tt.ioc_lookups l WHERE row_to_json(l)::text ~* '(TF|UH|MB|OT|GN|AB|SH|VT|US|HB|PD|HY)KEY-[0-9a-f]+'")
}
# Every form a key could be seen in if something of an answer were kept: whole,
# base64, either half, without its first character, and \u escaped.
python3 - "$scratch/keys" >"$scratch/keys.forms" <<'PY'
import base64, sys
for k in open(sys.argv[1]).read().split():
    b = k.encode()
    print(k, base64.b64encode(b).decode().rstrip("="), base64.urlsafe_b64encode(b).decode().rstrip("="),
          k[:len(k) // 2], k[len(k) // 2:], k[1:], "".join("\\u%04x" % c for c in b), sep="\n")
PY
chk_echo_sent() { # the fixture did send the key back, and in a hidden form where the mode says so
  local sent literal
  read -r sent literal <<<"$(ctl "http://127.0.0.1:$ctl_port/ctl/echoed")"
  last="answers carrying a key $sent, of them with the whole key as written $literal"
  [ "${sent:-0}" -ge 12 ] || return 1
  if [ "$echo_mode" = echo ]; then [ "$literal" = "$sent" ]; else [ "$literal" = 0 ]; fi
}
chk_echo_db() {
  local refused kept others keyed
  refused=$(sql "SELECT string_agg(DISTINCT provider, ' ' ORDER BY provider) FROM tt.ioc_lookups WHERE error = '$echoed'")
  kept=$(sql "SELECT count(*) FROM tt.ioc_lookups WHERE error = '$echoed' AND (verdict IS NOT NULL OR score IS NOT NULL OR raw_json IS NOT NULL OR coalesce(summary_json::text, '{}') NOT IN ('{}', 'null'))")
  others=$(sql "SELECT count(*) FROM tt.ioc_lookups WHERE provider NOT IN ('shodan_internetdb', 'crtsh', 'rdap') AND error IS DISTINCT FROM '$echoed'")
  sql "SELECT row_to_json(x)::text FROM tt.ioc_lookups x UNION ALL SELECT row_to_json(s)::text FROM tt.integration_state s UNION ALL SELECT row_to_json(t)::text FROM tt.tracked_iocs t UNION ALL SELECT row_to_json(a)::text FROM tt.audit_log a" >"$scratch/echo.db"
  keyed=$(grep -ciF -f "$scratch/keys.forms" "$scratch/echo.db" || true)
  last="refused: $refused; kept beside the error $kept; keyed providers with another outcome $others; lines with a key $keyed"
  [ "$refused" = 'abuseipdb greynoise hibp hybrid_analysis malwarebazaar otx pulsedive shodan threatfox urlhaus urlscan virustotal' ] &&
    [ "$kept" = 0 ] && [ "$others" = 0 ] && [ "$keyed" = 0 ] && [ -s "$scratch/echo.db" ]
}
chk_echo_api() {
  local v n=0 asked=0 logs
  for v in 45.9.148.10 shady-host.com "$sha" analyst@phish-mail.com; do
    req GET "ioc-tracker/iocs/$(ioc_id "$v")"
    [ "$code" = 200 ] && asked=$((asked + 1))
    if grep -qiF -f "$scratch/keys.forms" "$scratch/resp.json"; then n=$((n + 1)); fi
  done
  logs=$({ docker logs "$(cid worker)" 2>&1; docker logs "$(cid web)" 2>&1; docker logs "$(cid egress-proxy)" 2>&1; } | grep -ciF -f "$scratch/keys.forms" || true)
  last="indicators read $asked; answers with a key $n; log lines with a key $logs"
  [ "$asked" = 4 ] && [ "$n" = 0 ] && [ "$logs" = 0 ]
}
for echo_mode in echo echo-first echo-escaped echo-split echo-base64 echo-zero-width; do
  case "$echo_mode" in
    echo) how='as sent' ;;
    echo-first) how='with its first character \u escaped' ;;
    echo-escaped) how='fully \u escaped' ;;
    echo-split) how='split across two string values' ;;
    echo-base64) how='base64 encoded' ;;
    echo-zero-width) how='with a zero-width space inside it (also as a Shodan tag)' ;;
  esac
  reset_state
  track 45.9.148.10 true
  track shady-host.com true
  track "$sha" true
  track analyst@phish-mail.com true
  mode "$echo_mode"
  ON=all MIN_VT=0
  apply_config
  poll 30 settled_lookups || true
  check "the fixture sends every keyed provider its key back $how" chk_echo_sent
  check "every keyed provider (headers and the Shodan and Pulsedive query keys) echoing its key $how: the fixed error only, no verdict, tags or raw answer, no key in the database" chk_echo_db
  check "echoed $how: no key in an API answer or the worker, web or proxy log" chk_echo_api
  TT_IOC_ECHO_ID=$(ioc_id 45.9.148.10) TT_IOC_ECHO_FORMS="$scratch/keys.forms"
  export TT_IOC_ECHO_ID TT_IOC_ECHO_FORMS
  browser
  unset TT_IOC_ECHO_ID TT_IOC_ECHO_FORMS
done
leak_echo() { last="stored lookups holding a key: $echo_keyed"; [ "$echo_keyed" -ge 1 ]; }

# ── Switched off while a pass is running ──────────────────────────────────
# The fixture holds the first of eight due lookups until the provider has been
# switched off, so the pass is certainly between two lookups when it is.
reset_state
ips
mode hold
ON=threatfox
apply_config
held() { [ "$(fx_host threatfox.test)" -ge 1 ]; }
poll 30 held || true
ON=''
apply_config
sleep 8
fx_ctl release
sleep 6
chk_off_midpass() { last="requests $(fx_host threatfox.test); lookups stored $(lookups)"; [ "$(fx_host threatfox.test)" = 1 ] && [ "$(lookups)" = 1 ]; }
check 'a provider switched off during a pass with 8 indicators due: the request already sent is the only one' chk_off_midpass
# The same while the pass waits to reserve its call (a lock held on the
# provider's counter): the configuration is read again after the wait.
reset_state
track 45.9.148.10 true
sql "INSERT INTO tt.integration_state (integration_id) VALUES ('ioc:threatfox')" >/dev/null
sql "BEGIN; SELECT 1 FROM tt.integration_state WHERE integration_id = 'ioc:threatfox' FOR UPDATE; SELECT pg_sleep(90); COMMIT" >"$scratch/holder.log" 2>&1 &
holder=$!
holding() { [ "$(sql "SELECT count(*) FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND query LIKE '%pg_sleep(90)%' AND wait_event = 'PgSleep'")" = 1 ]; }
poll 15 holding || true
ON=threatfox
apply_config
waiting() { [ "$(sql "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE '%integration_state%'")" -ge 1 ]; }
saw_wait=0
if poll 30 waiting; then saw_wait=1; fi
ON=''
apply_config
sleep 8
sql "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND query LIKE '%pg_sleep(90)%'" >/dev/null
wait "$holder" 2>/dev/null
sleep 6
chk_off_waiting() { last="lock wait seen $saw_wait; requests $(fx_count)"; [ "$saw_wait" = 1 ] && [ "$(fx_count)" = 0 ] && [ "$(lookups)" = 0 ]; }
check 'a provider switched off while its lookup waits for the call counter: no request is made' chk_off_waiting

# ── A Shodan request that fails on the network ────────────────────────────
# Over the fixture's plain http the proxy answers for a dropped connection, so
# the category is proxy_denied or the fixed request failure; both are ours.
scn_drop() {
  reset_state
  track 45.9.148.10 true
  mode drop
  ON=shodan
  apply_config
  poll 40 lookups_ge 1 || true
  drop_err=$(sql "SELECT coalesce(string_agg(error, ','), '') FROM tt.ioc_lookups")
  drop_keyed=$(sql "SELECT count(*) FROM tt.ioc_lookups l WHERE row_to_json(l)::text LIKE '%SHKEY-%'")
  req GET "ioc-tracker/iocs/$(ioc_id 45.9.148.10)"
  drop_api=$(grep -cE 'SHKEY-' "$scratch/resp.json" || true)
  drop_log=$({ docker logs "$(cid worker)" 2>&1; docker logs "$(cid web)" 2>&1; } | grep -cE 'SHKEY-' || true)
  mode normal
}
scn_drop
chk_drop() { last="requests $(fx_host shodan.test); error: $drop_err; rows with the key $drop_keyed; API $drop_api; logs $drop_log"; { [ "$drop_err" = 'request: the lookup request failed' ] || [ "$drop_err" = proxy_denied ]; } && [ "$drop_keyed" = 0 ] && [ "$drop_api" = 0 ] && [ "$drop_log" = 0 ]; }
check 'a Shodan request that fails on the network stores an error with no key; none in the API answer or the logs' chk_drop
# The ioc-rawerr negative proof is a combined fault, on purpose: it puts the
# request URL (with the key) back into the error in place of LookupErr, and has
# describe keep the error's own words. A proof that only left out LookupErr
# could not fail: the egress client already strips the URL from net/http's
# errors, and describe stores one of its fixed categories for any error.
leak_rawerr() { last="stored errors holding the key: $drop_keyed"; [ "$drop_keyed" -ge 1 ]; }

# ── Daily cap and per-minute limit ────────────────────────────────────────
scn_cap() {
  reset_state
  ips
  ON=threatfox CAP_TF=3
  apply_config
  sleep 12
  cap_n=$(fx_host threatfox.test)
  cap_state=$(sql "SELECT coalesce((SELECT calls_today FROM tt.integration_state WHERE integration_id = 'ioc:threatfox'), 0)")
}
scn_cap
chk_cap() { last="requests $cap_n; counted $cap_state"; [ "$cap_n" = 3 ] && [ "$cap_state" = 3 ]; }
check 'daily cap 3 with 8 indicators due: exactly 3 requests, 3 counted' chk_cap
leak_cap() { last="requests with a cap of 3: $cap_n"; [ "$cap_n" -gt 3 ]; }
scn_minute() {
  reset_state
  ips
  for i in 1 2 3 4 5; do track "user$i@phish-mail.com" true; done
  ON='virustotal hibp' MIN_VT=4 MIN_HIBP=2
  apply_config
  sleep 14
  min_vt=$(fx_host virustotal.test) min_hibp=$(fx_host hibp.test)
}
scn_minute
chk_minute() { last="virustotal $min_vt (limit 4), hibp $min_hibp (limit 2); 8 and 5 due"; [ "$min_vt" = 4 ] && [ "$min_hibp" = 2 ]; }
check 'the per-minute limit: VirusTotal asked 4 times and HIBP twice with more due' chk_minute
leak_minute() { last="virustotal requests in seconds with a limit of 4 a minute: $min_vt"; [ "$min_vt" -gt 4 ]; }

# ── The Test button ───────────────────────────────────────────────────────
reset_state
chk_test_off() { req POST ioc-tracker/providers/crtsh/test '{}'; last="status $code"; [ "$code" = 409 ] && [ "$(fx_count)" = 0 ]; }
check 'testing a provider that is off is refused (409), with no request' chk_test_off
ON=all
apply_config
settle
chk_test_auth() {
  req_nocsrf POST ioc-tracker/providers/crtsh/test '{}'; local a=$code
  req_anon POST ioc-tracker/providers/crtsh/test '{}'; local b=$code
  req_anon GET ioc-tracker/providers; local c=$code
  req_nocsrf PUT ioc-tracker/providers/crtsh "{\"base\":\"$(file_hash)\",\"enabled\":false}"; local d=$code
  last="no CSRF $a; signed out $b and $c; save without CSRF $d; requests $(fx_count)"
  [ "$a" = 403 ] && { [ "$b" = 401 ] || [ "$b" = 403 ]; } && [ "$c" = 401 ] && [ "$d" = 403 ] && [ "$(fx_count)" = 0 ]
}
check 'testing and saving need a signed-in session and the CSRF header' chk_test_auth
for p in $all_providers; do req POST "ioc-tracker/providers/$p/test" '{}'; [ "$code" = 202 ] || fail "queue the test of $p ($code)"; done
tested() { [ "$(sql "SELECT count(*) FROM tt.integration_state WHERE integration_id LIKE 'ioc:%' AND last_test_result IS NOT NULL")" -ge 15 ]; }
poll 60 tested || true
chk_test() {
  local ok counted
  ok=$(sql "SELECT count(*) FROM tt.integration_state WHERE integration_id LIKE 'ioc:%' AND last_test_result ~ '^ok: (malicious|suspicious|benign|unknown), [0-9]+ tags, [0-9]+ related\$'")
  counted=$(sql "SELECT count(*) FROM tt.integration_state WHERE integration_id LIKE 'ioc:%' AND calls_today = 1")
  last="ok results $ok; counted once $counted; requests $(fx_count); results: $(sql "SELECT string_agg(integration_id || '=' || coalesce(last_test_result, '-'), '; ') FROM tt.integration_state WHERE last_test_result NOT LIKE 'ok%'")"
  [ "$ok" = 15 ] && [ "$counted" = 15 ] && [ "$(fx_count)" = 15 ] && [ "$(lookups)" = 0 ]
}
check 'Test (all fifteen): one lookup each through the worker, counted against the cap, keeping the verdict and two counts only' chk_test
chk_audit() {
  req PUT ioc-tracker/providers/crtsh "{\"base\":\"$(file_hash)\",\"daily_cap\":33}"
  local a=$code
  req PUT ioc-tracker/providers/crtsh "{\"base\":\"0000\",\"daily_cap\":34}"
  local b=$code
  req PUT ioc-tracker/providers/threatfox "{\"base\":\"$(file_hash)\",\"per_minute\":3}"
  local c=$code
  req PUT ioc-tracker/providers/nope "{\"base\":\"$(file_hash)\",\"enabled\":true}"
  local d=$code n t
  n=$(sql "SELECT count(*) FROM tt.audit_log WHERE action = 'ioc.provider.update' AND target = 'crtsh'")
  t=$(sql "SELECT count(*) FROM tt.audit_log WHERE action = 'ioc.provider.test'")
  last="save $a, stale $b, per-minute on a provider without one $c, unknown $d; update rows $n, test rows $t"
  [ "$a" = 200 ] && [ "$b" = 409 ] && [ "$c" = 400 ] && [ "$d" = 404 ] && [ "$n" -ge 1 ] && [ "$t" -ge 15 ] && grep -q 'daily_cap: 33' "$TT_CONFIG" && ! grep -q 'daily_cap: 34' "$TT_CONFIG"
}
check 'a save writes the file and is audited; a stale one is refused (409), as are an absent per-minute limit (400) and an unknown provider (404)' chk_audit

# ── Hostile answers, and the pages in a browser ───────────────────────────
scn_hostile() {
  run_all hostile
  bad_links=$(sql "SELECT count(*) FROM tt.ioc_lookups WHERE summary_json->>'link' IS NOT NULL AND summary_json->>'link' <> '' AND summary_json->>'link' !~ '^https://'")
  h_text=$(sql "SELECT count(*) FROM tt.ioc_lookups WHERE summary_json::text LIKE '%<img src=x%'")
}
scn_hostile
chk_hostile() { last="non-https links $bad_links; results holding the markup as text $h_text"; [ "$bad_links" = 0 ] && [ "$h_text" -ge 10 ]; }
check 'hostile answers: markup is kept as text, a javascript: link from a provider is replaced by its own https page' chk_hostile
leak_link() { last="non-https links stored: $bad_links"; [ "$bad_links" -ge 1 ]; }

# The browser looks at those hostile results; nothing more is looked up.
sql 'UPDATE tt.tracked_iocs SET share = false' >/dev/null
ON='' NOKEY=greynoise MIN_VT=4
apply_config
settle
sql "DELETE FROM tt.integration_state" >/dev/null
TT_IOC_ID=$(ioc_id 45.9.148.10)
export TT_IOC_ID
browser

# ── No key anywhere it should not be ──────────────────────────────────────
# Logs of containers that are about to be replaced are kept in the scratch
# directory (never shown) so the scan covers them.
snap_logs() {
  local c l
  for c in worker web egress-proxy; do
    l=$(docker logs "$(cid "$c")" 2>&1) # kept unredacted for the key scan, never shown
    printf '%s\n' "$l" >>"$scratch/$c.all"
  done
}
chk_no_secrets() {
  local n=0 f
  snap_logs
  sql "SELECT row_to_json(x)::text FROM tt.ioc_lookups x UNION ALL SELECT row_to_json(s)::text FROM tt.integration_state s
    UNION ALL SELECT row_to_json(a)::text FROM tt.audit_log a UNION ALL SELECT row_to_json(v)::text FROM tt.config_versions v
    UNION ALL SELECT row_to_json(t)::text FROM tt.tracked_iocs t" >"$scratch/db.dump"
  req GET ioc-tracker/providers
  cp "$scratch/resp.json" "$scratch/api-providers.json"
  req GET "ioc-tracker/iocs/$TT_IOC_ID"
  cp "$scratch/resp.json" "$scratch/api-ioc.json"
  local where=""
  for f in worker.all web.all egress-proxy.all db.dump api-providers.json api-ioc.json browser.log config/threattracker.yaml; do
    if grep -qF -f "$scratch/keys" "$scratch/$f"; then n=$((n + 1)) where="$where $f"; fi
  done
  last="places that hold a key: $n$where; key count $(grep -c . "$scratch/keys")"
  [ "$n" = 0 ] && [ "$(grep -c . "$scratch/keys")" = 12 ] && [ -s "$scratch/db.dump" ] && [ -s "$scratch/worker.all" ]
}
check 'none of the twelve keys is in the worker, web or proxy log, the database (lookups, state, audit, config history), the config file or an API answer' chk_no_secrets

if [ -n "${IOC_PROVIDERS_E2E_SKIP_NEG:-}" ]; then echo "negative proofs skipped (IOC_PROVIDERS_E2E_SKIP_NEG is set; a full run never sets it)"; [ "$failed" -eq 0 ]; exit; fi

# ── Negative proofs: the same checks against deliberately broken builds ───
echo "negative: building the deliberately broken image"
if docker build -q --build-arg GO_TAGS="e2e brokensrc" -t "$project-broken:local" "$repo_root" >"$scratch/nb.log" 2>&1; then pass 'build the deliberately broken image'; else fail 'build the deliberately broken image'; redact <"$scratch/nb.log" | tail -n 20; exit 1; fi
new_session() {
  TT_UI_SESSION=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
  export TT_UI_SESSION
  sql "INSERT INTO tt.sessions (id_hash, user_id, expires_at, reauth_at) SELECT sha256(convert_to('$TT_UI_SESSION', 'UTF8')), id, now() + interval '3 hours', now() FROM tt.users WHERE username='e2e'" >/dev/null
}
swap_break() { # FAULT: web and the worker on the broken image with the fault switched on
  # unlock delivers the secret files the config names: all of them, providers off.
  T_ON=true ON='' NOKEY=''
  apply_config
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
# expect_leak FAULT LABEL SCENARIO LEAK-CHECK: the broken build must show the forbidden behaviour.
expect_leak() {
  local fault=$1 label=$2 scenario=$3 leak=$4
  neg_ran=$((neg_ran + 1))
  last=
  if ! swap_break "$fault"; then return; fi
  "$scenario"
  if "$leak"; then pass "negative: $label"; else fail "negative: $label (the broken build did not do the forbidden thing)"; fi
}
scn_redirect_broken() {
  reset_state
  track 45.9.148.10 true
  mode redirect
  ON=greynoise
  apply_config
  poll 40 lookups_ge 1 || true
  red_leak=$(fx_host leak.test)
}
leak_redirect() { last="requests at the redirect target: $red_leak"; [ "$red_leak" -ge 1 ]; }
avoid_midnight
expect_leak ioc-noshare 'with the share check removed unshared indicators are sent' scn_unshared leak_unshared
expect_leak ioc-noreserve 'with the cap check removed a cap of 3 lets more requests go out' scn_cap leak_cap
expect_leak ioc-nominute 'with the per-minute check removed VirusTotal is asked more than 4 times a minute' scn_minute leak_minute
expect_leak ioc-rawerr 'with error scrubbing removed the Shodan key is in the stored error' scn_drop leak_rawerr
expect_leak ioc-linkscheme 'with the link check removed a javascript: link is stored' scn_hostile leak_link
expect_leak ioc-redirect 'with redirect following on the redirect target is reached' scn_redirect_broken leak_redirect
expect_leak ioc-echo 'with the echoed-key refusal removed a key reaches the stored lookups' scn_echo leak_echo
printf 'negative proofs executed: %s (expected %s)\n' "$neg_ran" "$neg_expected"
if [ "$neg_ran" -eq "$neg_expected" ]; then pass "every negative proof ran ($neg_ran of $neg_expected)"; else fail "negative proofs executed: $neg_ran, expected $neg_expected"; fi

[ "$failed" -eq 0 ]
