#!/usr/bin/env bash
# The journey end to end (design §14.1): `make journey-e2e`. One Playwright run
# (web/e2e/journey.spec.ts) against the real Compose stack walks the user's path:
#   first-run setup with the token, password and a passkey (virtual authenticator),
#   sign out and in, a fixture feed source, items, the CVE, IOC and actor counts of a
#   golden corpus (web/e2e/fixtures), the grouping modes, widgets, tabs, theme and
#   layout that survive a reload, the item drawer and its IOC line, the mock
#   integration's Test, the config file round trip (a UI change in the file with its
#   comments, a hand edit within 5 s, an invalid hand edit that keeps the last good
#   configuration and shows the banner, a stale save refused), and retention that
#   removes an old item and keeps a watchlist hit. Zero CSP violations throughout.
#
# It is a smoke-level walk, not a re-test of every edge: each per-card suite still
# owns its details. It reuses their helpers (scripts/e2e-common.sh, unlock.sh,
# redact.sh, the e2e fixtures and web/e2e/ui-helpers.ts).
#
# The stack is the e2e build (the mock integration and the 1440x faster nightly jobs
# exist only there). A fixture on a public-range address serves the golden feed and
# the mock provider, reached only through the egress proxy, so no internet is needed.
#
# Isolation: one unique Compose project, free loopback ports, one scratch directory;
# everything of this run is removed on exit, abort or failure. No secret is printed:
# the setup token and passwords stay in the environment of the browser run and logs
# shown on a failure go through redact().
#
# Needs bash, Docker with Compose, Node/npm, Python 3, curl, openssl, Go.
# TT_JOURNEY_BROWSER_DOCKER=1 uses a disposable pinned Chromium container instead of
# a native one. TT_JOURNEY_HOLD=SECONDS (debugging) waits that long before the browser
# run and writes the environment to a 0600 file in the scratch directory.
set -uo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-journey-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-journey-e2e.XXXXXX") || exit 1
# shellcheck source=e2e-common.sh
. "$repo_root/scripts/e2e-common.sh"
export BUILDX_CONFIG="$scratch/buildx"
export npm_config_cache="${npm_config_cache:-$scratch/npm-cache}"
export PLAYWRIGHT_BROWSERS_PATH="${PLAYWRIGHT_BROWSERS_PATH:-$scratch/browsers}"
stack_up=0
browser_container="$project-browser"
images=("$project:local" "$project-postgres:local" "$project-smokescreen:local")
pinned_playwright_image='mcr.microsoft.com/playwright:v1.66.0-noble@sha256:34fd38488e4367bb217f88795119f8f07eb2822ee8684d7f24d3430945319bbe' # as in ui-e2e and auth-e2e
scale=1440 # the nightly jobs and source intervals run this many times faster (a day is 60 s)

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
  docker network rm "$project-probe" >/dev/null 2>&1 || true
  give_back_scratch
  docker image rm "${images[@]}" >/dev/null 2>&1 || true
  leftovers_check
  chmod -R u+rwx "$scratch" >/dev/null 2>&1
  rm -rf "$scratch" "$repo_root/web/test-results"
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
timeout 20 docker version >/dev/null 2>&1 || { fail 'the Docker daemon answers'; exit 1; }

# ── Setup ─────────────────────────────────────────────────────────────────

pub_prefix=$(pick_prefix 11) || { fail 'find a free public-range test subnet'; exit 1; }
pub_ip="$pub_prefix.10"
pass "test subnet chosen (public-range $pub_prefix.0/24)"
TT_PORT=$(free_port) || exit 1
ctl_port=$(free_port) || exit 1

cat >"$scratch/compose.journey.yaml" <<YAML
services:
  web:
    image: $project:local
    build:
      args:
        GO_TAGS: e2e
  worker:
    image: $project:local
    build:
      args:
        GO_TAGS: e2e
    environment:
      TT_E2E_TIME_SCALE: "$scale"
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
    environment:
      FIXTURE_GOLDEN_FEED: /fixtures/golden-feed.xml
    volumes:
      - "$repo_root/web/e2e/fixtures:/fixtures:ro"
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
# web (uid 65532) saves the config through its API, so the directory is open to it
# (a throwaway scratch directory; it holds references, never secrets). On native
# Linux a bind mount keeps the host owner and mode.
chmod 0777 "$scratch/config"
chmod 0755 "$scratch/certs"
export TT_CONFIG_DIR="$scratch/config" TT_CERTS_DIR="$scratch/certs" TT_CONFIG="$scratch/config/threattracker.yaml"
export TT_SECRETS_STORE="$scratch/secrets" TT_SECRETS_STAGE="$scratch/run-secrets"
export TT_BIND_ADDR=127.0.0.1 TT_PORT
export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="$repo_root/compose.yaml:$scratch/compose.journey.yaml"
compose=(docker compose -p "$project" --project-directory "$repo_root" -f "$repo_root/compose.yaml" -f "$scratch/compose.journey.yaml")
printf 'server:\n  bind_addr: 127.0.0.1\n  hostname: localhost\n  port: %s\n' "$TT_PORT" >"$TT_CONFIG"
if (umask 077 && env TT_SECRETS_PROVIDER=file "$repo_root/scripts/init.sh" >"$scratch/init.log" 2>&1); then pass 'generate isolated startup secrets'; else fail 'generate isolated startup secrets'; redact <"$scratch/init.log" | tail -n 20; exit 1; fi
chmod -R a+rwX "$scratch/config"
cp "$TT_CONFIG" "$scratch/init.yaml"
if grep -Eq '^(sources|integrations|auth|grouping|retention|watchlist|dashboards|appearance):' "$scratch/init.yaml"; then fail 'the init config must not set sources, integrations, auth, grouping, retention, watchlist, dashboards or appearance (the suite appends them)'; exit 1; fi
# The starting config: a comment every UI save must keep, password + passkey sign-in,
# a short retention with one watchlist keyword, the mock integration (off), no
# sources, no dashboards (so the presets are offered).
{
  printf '# journey-e2e: this comment must survive every UI save\n'
  cat "$scratch/init.yaml"
  cat <<YAML
auth:
  default_mode: password+passkey
grouping:
  mode: cve+title
  title_similarity: 0.6
  window: 72h
retention:
  items: 7d
  keep_watchlist_hits: true
  audit_log: 60d
watchlist:
  keywords: [ransomware]
  vendors: []
  products: []
  cves: []
  actors: []
integrations:
  mock:
    enabled: false
    endpoint: http://mock.test/lookup
    interval: 1d
    daily_cap: 3
    lookback: 7d
YAML
} >"$scratch/config/.new" && chmod 0644 "$scratch/config/.new" && mv "$scratch/config/.new" "$TT_CONFIG"
if (cd "$repo_root" && go run -tags e2e ./cmd/threattracker config validate >/dev/null 2>"$scratch/validate.log"); then pass 'the starting config is valid (e2e build)'; else fail 'the starting config is valid (e2e build)'; redact <"$scratch/validate.log" | head -n 10; exit 1; fi

stack_up=1
echo "build: image, postgres and proxy (several minutes the first time)"
if "${compose[@]}" build >"$scratch/build.log" 2>&1; then pass 'build the e2e-tagged image and the proxy'; else fail 'build the e2e-tagged image and the proxy'; redact <"$scratch/build.log" | tail -n 40; exit 1; fi
if "$repo_root/scripts/unlock.sh" >"$scratch/unlock.log" 2>&1; then pass 'start and unlock the stack'; else fail 'start and unlock the stack'; redact <"$scratch/unlock.log" | tail -n 40; "${compose[@]}" logs --no-color --tail=40 2>&1 | redact; exit 1; fi
if "${compose[@]}" up -d --no-deps fixture >"$scratch/fixture.log" 2>&1; then pass 'start the fixture (golden feed and mock provider on a public-range address)'; else fail 'start the fixture'; redact <"$scratch/fixture.log" | tail -n 20; exit 1; fi

cid() { "${compose[@]}" ps -aq "$1" 2>/dev/null | head -n 1; }
all_healthy() { for s in web worker postgres egress-proxy; do [ "$(health_of "$(cid "$s")")" = healthy ] || return 1; done; }
if poll 90 all_healthy; then pass 'web, worker, egress-proxy and postgres healthy'; else fail 'web, worker, egress-proxy and postgres healthy'; "${compose[@]}" ps; "${compose[@]}" logs --no-color --tail=40 2>&1 | redact; exit 1; fi
postgres_id=$(cid postgres)
worker_id=$(cid worker)
web_id=$(cid web)
if poll 60 bash -c 'docker logs "$0" 2>&1 | grep -q "egress policy loaded"' "$(cid egress-proxy)"; then pass 'egress-proxy loaded its first policy'; else fail 'egress-proxy loaded its first policy'; exit 1; fi
if poll 30 bash -c "curl -s --noproxy '*' --max-time 3 http://127.0.0.1:$ctl_port/ctl/ping | grep -q pong"; then pass 'fixture control port answers'; else fail 'fixture control port answers'; exit 1; fi
if poll 60 bash -c 'docker logs "$0" 2>&1 | grep -q "integrations started"' "$worker_id"; then pass 'the worker started the integration framework'; else fail 'the worker started the integration framework'; exit 1; fi
if poll 60 bash -c 'docker logs "$0" 2>&1 | grep -q "grouping and retention starting"' "$worker_id"; then pass 'the worker started the grouping and retention passes'; else fail 'the worker started the grouping and retention passes'; exit 1; fi

# The first-run setup token: read privately, never echoed.
TT_J_TOKEN=
for _ in $(seq 1 30); do
  TT_J_TOKEN=$("${compose[@]}" logs --no-color web 2>/dev/null | sed -n 's/.*"msg":"first-run setup token".*"setup_token":"\([^"]*\)".*/\1/p' | tail -n 1)
  [ -n "$TT_J_TOKEN" ] && break
  sleep 1
done
if [ "${#TT_J_TOKEN}" -eq 43 ]; then pass 'web emits one first-run setup token'; else fail 'web emits one first-run setup token'; exit 1; fi
export TT_J_TOKEN
export TT_UI_URL="https://localhost:$TT_PORT" TT_UI_CONFIG="$TT_CONFIG" TT_UI_POSTGRES="$postgres_id" TT_J_CTL="http://127.0.0.1:$ctl_port"
export TT_J_FIXTURES="$repo_root/web/e2e/fixtures" TT_J_WEB="$web_id" TT_J_WORKER="$worker_id"

# ── Browser ───────────────────────────────────────────────────────────────

if (cd "$repo_root/web" && npm ci) >"$scratch/playwright-install.log" 2>&1; then pass 'install pinned Playwright'; else fail 'install pinned Playwright'; exit 1; fi
if [ "${TT_JOURNEY_BROWSER_DOCKER:-0}" = 1 ]; then
  if ! docker run -d --name "$browser_container" -p 127.0.0.1::3000 --shm-size=1g \
    -v "$repo_root/web/node_modules:/deps/node_modules:ro" "$pinned_playwright_image" \
    node /deps/node_modules/playwright/cli.js run-server --host 0.0.0.0 --port 3000 >"$scratch/browser-container.log" 2>&1; then fail 'start pinned Docker Chromium'; exit 1; fi
  browser_port=$(docker port "$browser_container" 3000/tcp | head -n 1)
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

if [ -n "${TT_JOURNEY_HOLD:-}" ]; then
  # Debugging aid: the environment of the browser run, in a file only this user can read.
  ( umask 077; { env | grep -E '^(TT_UI_|TT_J_|TT_PLAYWRIGHT_WS|PLAYWRIGHT_BROWSERS_PATH|npm_config_cache)' | sed 's/^/export /'; } >"$scratch/hold.env" )
  printf 'holding for %s s; environment in %s/hold.env\n' "$TT_JOURNEY_HOLD" "$scratch"
  for _ in $(seq 1 "$TT_JOURNEY_HOLD"); do sleep 1; done # in short steps, so an abort is handled at once
fi

if (cd "$repo_root/web" && npx playwright test --config e2e/journey.config.ts) >"$scratch/journey.log" 2>&1; then browser_status=0; else browser_status=1; fi
while IFS= read -r line; do
  case "$line" in
    PASS\ *) pass "${line#PASS }" ;;
    FAIL\ *) fail "${line#FAIL }" ;;
    "     "*) printf '%s\n' "$line" | redact ;;
  esac
done <"$scratch/journey.log"
if [ "$browser_status" -ne 0 ] && ! grep -q '^FAIL ' "$scratch/journey.log"; then fail 'browser proof runner'; redact <"$scratch/journey.log" | tail -n 30; fi
unset TT_J_TOKEN

if (cd "$repo_root" && go run -tags e2e ./cmd/threattracker config validate >/dev/null 2>"$scratch/validate.log"); then pass 'the config file written by the UI still validates'; else fail 'the config file written by the UI still validates'; redact <"$scratch/validate.log" | head -n 10; fi
# The record of UI saves: every one is a version made in the UI, and each has an audit row.
ui_versions=$(sql "SELECT count(*) FROM tt.config_versions WHERE origin='ui'")
ui_audits=$(sql "SELECT count(*) FROM tt.audit_log WHERE action IN ('dashboards.update','appearance.update','integration.update','source.add')")
if [ "${ui_versions:-0}" -gt 0 ] && [ "${ui_audits:-0}" -ge "${ui_versions:-0}" ]; then pass "UI saves are recorded: $ui_versions config versions from the UI, $ui_audits audit rows"; else fail "UI saves are recorded (config versions from the UI: ${ui_versions:-?}, audit rows: ${ui_audits:-?})"; fi
[ "$failed" -eq 0 ]
