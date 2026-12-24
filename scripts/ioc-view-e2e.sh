#!/usr/bin/env bash
# End-to-end proof for the IOC Tracker view (design §8.1, §8.4, §8.6, §8.2): `make ioc-view-e2e`.
#
# A real browser against the real Compose stack (e2e build: the mock lookup
# provider and the fixture feed of ioc-e2e): the top-bar switch and URLs, single,
# bulk and imported submissions, the list and its filters, the detail panels, the
# changed badge and history, the ioc-hits widget, Track from item detail, export,
# keyboard reach, that no indicator is ever a link, refusals and the CSP. The
# backend itself (roles, caps, share-off zero calls) is ioc-e2e's job.
#
# Negative proofs: one image is built with the front end's VITE_TT_BREAK=1; five
# faults are switched on one at a time in the browser (localStorage "tt-break")
# and the matching check must FAIL each time. A full run must execute all five.
# IOC_VIEW_E2E_SKIP_NEG skips them (quick local runs only).
#
# Isolation: one unique Compose project and one free loopback port per run; the
# suite only touches containers, networks, volumes and images of its own project
# and cleans them up on exit, abort or failure. No secret is printed: the seeded
# session token stays in the environment of the browser run, and every log shown
# on a failure goes through redact().
#
# Needs bash, Docker with Compose, Go, Node/npm, Python 3, curl, openssl.
# TT_UI_BROWSER_DOCKER=1 uses a disposable pinned Chromium container instead of a
# native one.
set -uo pipefail
repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-iocview-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-ioc-view-e2e.XXXXXX") || exit 1
# shellcheck source=e2e-common.sh
. "$repo_root/scripts/e2e-common.sh"
export BUILDX_CONFIG="$scratch/buildx"
stack_up=0
neg_ran=0
neg_expected=5 # the number of expect_leak calls below; update it with the list
images=("$project:local" "$project-postgres:local" "$project-smokescreen:local" "$project-broken:local")
browser_container="$project-browser"
scale=60 # a re-check interval runs this many times faster
export npm_config_cache="${npm_config_cache:-$scratch/npm-cache}"
export PLAYWRIGHT_BROWSERS_PATH="${PLAYWRIGHT_BROWSERS_PATH:-$scratch/browsers}"

cleanup() {
  status=$?
  trap - EXIT
  last=
  if [ "$stack_up" -eq 1 ]; then
    if "${compose[@]}" down -v --remove-orphans >"$scratch/cleanup.log" 2>&1; then pass 'cleanup isolated compose project and volumes'; else fail 'cleanup isolated compose project and volumes'; fi
  fi
  docker rm -fv "$browser_container" >/dev/null 2>&1 || true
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

for tool in docker python3 curl openssl go node npm; do
  command -v "$tool" >/dev/null 2>&1 || { fail "$tool is required"; exit 1; }
done
timeout 20 docker version >/dev/null 2>&1 || { fail 'the Docker daemon answers'; exit 1; }

# ── Setup ─────────────────────────────────────────────────────────────────

pub_prefix=$(pick_prefix 11) || { fail 'find a free public-range test subnet'; exit 1; }
pub_ip="$pub_prefix.10"
pass "test subnet chosen (public-range $pub_prefix.0/24)"
TT_PORT=$(free_port) || exit 1
ctl_port=$(free_port) || exit 1

cat >"$scratch/compose.iocview.yaml" <<YAML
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
export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="$repo_root/compose.yaml:$scratch/compose.iocview.yaml"
compose=(docker compose -p "$project" --project-directory "$repo_root" -f "$repo_root/compose.yaml" -f "$scratch/compose.iocview.yaml")
printf 'server:\n  bind_addr: 127.0.0.1\n  hostname: localhost\n  port: %s\n' "$TT_PORT" >"$TT_CONFIG"
if (umask 077 && env TT_SECRETS_PROVIDER=file "$repo_root/scripts/init.sh" >"$scratch/init.log" 2>&1); then pass 'generate isolated startup secrets'; else fail 'generate isolated startup secrets'; redact <"$scratch/init.log" | tail -n 20; exit 1; fi
chmod -R a+rwX "$scratch/config"
cp "$TT_CONFIG" "$scratch/init.yaml"
if grep -Eq '^(sources|integrations|ioc_tracker):' "$scratch/init.yaml"; then fail 'the base config must not set sources, integrations or ioc_tracker (the suite appends them)'; exit 1; fi

{
  cat "$scratch/init.yaml"
  printf 'ioc_tracker:\n  enabled: true\n  default_recheck: 24h\n  default_share: false\n  max_tracked: 5000\n'
  printf '  providers:\n    mock:\n      enabled: true\n      endpoint: http://mock.test/ioc\n      daily_cap: 1000\n'
  printf 'sources:\n  - id: fx-ioc\n    name: "fx-ioc"\n    type: feed\n    url: http://feeds.test/ioc-feed.xml\n    enabled: true\n    interval: 1m\n    tags: [e2e]\n    trust: 3\n'
} >"$scratch/config/.new" && chmod 0644 "$scratch/config/.new" && mv "$scratch/config/.new" "$TT_CONFIG"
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
if poll 30 bash -c "curl -s --noproxy '*' --max-time 3 http://127.0.0.1:$ctl_port/ctl/ping | grep -q pong"; then pass 'fixture control port answers'; else fail 'fixture control port answers'; exit 1; fi
if poll 60 bash -c 'docker logs "$0" 2>&1 | grep -q "ioc tracker started"' "$(cid worker)"; then pass 'the worker started the IOC Tracker'; else fail 'the worker started the IOC Tracker'; exit 1; fi

# A signed-in user and session for the browser. The sign-in flows have their own suite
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
export TT_UI_SESSION TT_UI_URL="$base_url" TT_UI_CONFIG="$TT_CONFIG" TT_UI_POSTGRES="$postgres_id" TT_IOC_CTL="http://127.0.0.1:$ctl_port"
check_session() { [ -n "$(curl -sk --noproxy '*' --max-time 10 -H "Cookie: __Host-tt_session=$TT_UI_SESSION" "$base_url/api/session" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("csrf","") if d.get("authenticated") else "")')" ]; }
if check_session; then pass 'a seeded signed-in session is accepted by web'; else fail 'a seeded signed-in session is accepted by web'; exit 1; fi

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

if run_spec ioc-view.spec.ts "$scratch/view.log"; then browser_status=0; else browser_status=1; fi
while IFS= read -r line; do
  case "$line" in
    PASS\ *) pass "${line#PASS }" ;;
    FAIL\ *) fail "${line#FAIL }" ;;
    "     "*) printf '%s\n' "$line" | redact ;;
  esac
done <"$scratch/view.log"
if [ "$browser_status" -ne 0 ] && ! grep -q '^FAIL ' "$scratch/view.log"; then fail 'browser proof runner'; redact <"$scratch/view.log" | tail -n 30; fi

# ── Negative proofs: the same checks against a deliberately broken front end ─
if [ -n "${IOC_VIEW_E2E_SKIP_NEG:-}" ]; then echo "negative proofs skipped (IOC_VIEW_E2E_SKIP_NEG is set; a full run never sets it)"; [ "$failed" -eq 0 ]; exit; fi
new_session() {
  TT_UI_SESSION=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
  export TT_UI_SESSION
  sql "INSERT INTO tt.sessions (id_hash, user_id, expires_at, reauth_at) SELECT sha256(convert_to('$TT_UI_SESSION', 'UTF8')), id, now() + interval '3 hours', now() FROM tt.users WHERE username='e2e'" >/dev/null
}
echo "negative: building the deliberately broken image"
if docker build -q --build-arg GO_TAGS=e2e --build-arg VITE_TT_BREAK=1 -t "$project-broken:local" "$repo_root" >"$scratch/nb.log" 2>&1; then pass 'build the deliberately broken image'; else fail 'build the deliberately broken image'; redact <"$scratch/nb.log" | tail -n 20; exit 1; fi
new_session
if ! { TT_SRC_IMAGE="$project-broken:local" "${compose[@]}" up -d --no-deps --force-recreate web && TT_SRC_IMAGE="$project-broken:local" "$repo_root/scripts/unlock.sh"; } >"$scratch/swap.log" 2>&1; then fail 'start the broken build'; redact <"$scratch/swap.log" | tail -n 20; exit 1; fi
if ! poll 90 all_healthy; then fail 'the broken build did not become healthy'; exit 1; fi
poll 20 check_session || { fail 'the broken build rejected the seeded session'; exit 1; }
# expect_leak FAULT LABEL: the neg spec prints LEAK when its check failed on the broken build.
expect_leak() {
  neg_ran=$((neg_ran + 1))
  new_session
  if TT_IOC_NEG="$1" run_spec ioc-view-neg.spec.ts "$scratch/neg-$1.log" && grep -q '^LEAK ' "$scratch/neg-$1.log"; then
    pass "negative: $2"
  else
    fail "negative: $2 (the broken build was not caught)"; redact <"$scratch/neg-$1.log" | tail -n 8
  fi
}
expect_leak ioc-view-link 'with an indicator rendered as a link the "no indicator is a link" check fails'
expect_leak ioc-share-on 'with the share toggle on by default the default-off check fails'
expect_leak ioc-track-share 'with Track sending share=true the indicator is saved shared'
expect_leak ioc-delete-noconfirm 'with the confirm removed Delete acts at once'
expect_leak ioc-history-flat 'with the comparison removed a changed answer is not highlighted'
printf 'negative proofs executed: %s (expected %s)\n' "$neg_ran" "$neg_expected"
if [ "$neg_ran" -eq "$neg_expected" ]; then pass "every negative proof ran ($neg_ran of $neg_expected)"; else fail "negative proofs executed: $neg_ran, expected $neg_expected"; fi

[ "$failed" -eq 0 ]
