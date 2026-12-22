#!/usr/bin/env bash
# End-to-end proof for the UI shell (design §8.1, §9.2): theme, tabs, the draggable
# grid, sync with the config file, presets, the API's refusals and a strict CSP,
# driven in a real browser against the real Compose stack.
#
# Isolation: one unique Compose project and one free loopback port per run; the
# suite only ever touches containers, networks, volumes and images of its own
# project, and cleans them up on exit, abort or failure. No secret is printed:
# the seeded session token and the CSRF token stay in the environment of the
# browser run, and logs shown on a failure go through redact().
#
# Negative proofs: one image is built with the brokensrc tag; six faults are
# switched on one at a time (TT_E2E_BREAK) and the matching check must FAIL
# each time. A full run must execute all six (it counts them).
#
# Needs bash, Docker with Compose, Node/npm, Python 3, curl, openssl.
# TT_UI_BROWSER_DOCKER=1 uses a disposable pinned Chromium container instead of a
# native one.
set -uo pipefail
repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-ui-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-ui-e2e.XXXXXX") || exit 1
export BUILDX_CONFIG="$scratch/buildx"
export npm_config_cache="${npm_config_cache:-$scratch/npm-cache}"
export PLAYWRIGHT_BROWSERS_PATH="${PLAYWRIGHT_BROWSERS_PATH:-$scratch/browsers}"
passed=0
failed=0
neg_ran=0
neg_expected=6 # the number of faults in the negative section below; update it with the list
stack_up=0
browser_container="$project-browser"
images=("$project:local" "$project-postgres:local" "$project-smokescreen:local" "$project-broken:local")

pass() { passed=$((passed + 1)); printf 'PASS %s\n' "$1"; }
fail() { failed=$((failed + 1)); printf 'FAIL %s\n' "$1"; }
poll() {
  local n=$1
  shift
  for _ in $(seq 1 "$n"); do "$@" && return 0; sleep 1; done
  return 1
}

cat >"$scratch/compose.ui.yaml" <<YAML
services:
  web:
    image: \${TT_UI_IMAGE:-$project:local}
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
compose=(docker compose -p "$project" --project-directory "$repo_root" -f "$repo_root/compose.yaml" -f "$scratch/compose.ui.yaml")

# give_back_scratch: web (uid 65532) creates .history with mode 0700 in the bind-mounted
# config directory; on native Linux the host user can neither enter nor remove it, so hand
# the tree back from a one-shot container of this run (before the images go).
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
  if docker container inspect "$browser_container" >/dev/null 2>&1; then
    if docker rm -fv "$browser_container" >/dev/null 2>&1; then pass 'cleanup Chromium container'; else fail 'cleanup Chromium container'; fi
  fi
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

mkdir -p "$scratch/config" "$scratch/secrets" "$scratch/certs"
# Close the allocation socket before Compose binds; no background process.
TT_PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])') || exit 1
printf 'server:\n  bind_addr: 127.0.0.1\n  hostname: localhost\n  port: %s\n' "$TT_PORT" >"$scratch/config/threattracker.yaml"
# web (uid 65532) saves the config through the UI endpoints, so the directory is
# open to it (a throwaway scratch directory; it holds references, never secrets).
chmod 0777 "$scratch/config"
chmod 0755 "$scratch/certs"
export TT_CONFIG_DIR="$scratch/config" TT_CERTS_DIR="$scratch/certs"
export TT_SECRETS_STORE="$scratch/secrets" TT_SECRETS_STAGE="$scratch/run-secrets"
export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="$repo_root/compose.yaml:$scratch/compose.ui.yaml"
export TT_CONFIG="$scratch/config/threattracker.yaml" TT_BIND_ADDR=127.0.0.1 TT_PORT
if (umask 077 && env TT_SECRETS_PROVIDER=file "$repo_root/scripts/init.sh" >"$scratch/init.log" 2>&1); then pass 'generate isolated startup secrets'; else fail 'generate isolated startup secrets'; redact <"$scratch/init.log" | tail -n 20; exit 1; fi
chmod -R a+rwX "$scratch/config"
# The starting config carries a comment that every UI save must keep, and no
# dashboards or appearance at all (so presets are offered and defaults apply).
{ printf '# ui-e2e: this comment must survive every UI save\n'; cat "$scratch/config/threattracker.yaml"; } >"$scratch/base.yaml"
chmod 0644 "$scratch/base.yaml"
cat "$scratch/base.yaml" >"$TT_CONFIG"
if grep -Eq '^(dashboards|appearance):' "$TT_CONFIG"; then fail 'the starting config must not set dashboards or appearance'; exit 1; fi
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

# ── An authenticated session for the browser ──────────────────────────────
# The sign-in flows have their own suite (auth-e2e). Here a signed-in user and
# session are seeded straight into the database; the browser carries the cookie.
TT_UI_SESSION=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
sql "INSERT INTO tt.users (username, auth_mode) VALUES ('e2e', 'passkey-only');
INSERT INTO tt.webauthn_credentials (user_id, credential_id, public_key) SELECT id, '\\x0102030405', '\\x00' FROM tt.users WHERE username='e2e';
INSERT INTO tt.sessions (id_hash, user_id, expires_at, reauth_at) SELECT sha256(convert_to('$TT_UI_SESSION', 'UTF8')), id, now() + interval '3 hours', now() FROM tt.users WHERE username='e2e'" >/dev/null
export TT_UI_SESSION
# web decided at start-up that no account exists (first-run setup); restart it (and
# unlock again, a restarted web is locked) so it sees the seeded account.
if ! { "${compose[@]}" restart web && "$repo_root/scripts/unlock.sh"; } >"$scratch/restart.log" 2>&1; then fail 'restart web to see the seeded account'; redact <"$scratch/restart.log" | tail -n 20; exit 1; fi
poll 60 all_healthy || { fail 'web healthy after the restart'; exit 1; }
export TT_UI_URL="https://localhost:$TT_PORT" TT_UI_CONFIG="$TT_CONFIG" TT_UI_POSTGRES="$postgres_id"
check_session() { [ -n "$(curl -sk --noproxy '*' --max-time 10 -H "Cookie: __Host-tt_session=$TT_UI_SESSION" "$TT_UI_URL/api/session" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("csrf","") if d.get("authenticated") else "")')" ]; }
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

# reset_config: the starting config again (no dashboards, no appearance), swapped in atomically.
reset_config() {
  cp "$scratch/base.yaml" "$scratch/config/.reset" && chmod 0644 "$scratch/config/.reset" && mv "$scratch/config/.reset" "$TT_CONFIG"
  sleep 4 # the watcher polls every 2 s
}
# run_spec SPEC LOG: runs one Playwright spec; output lines PASS/FAIL/LEAK are kept in LOG.
run_spec() {
  (cd "$repo_root/web" && TT_UI_SPEC="$1" npx playwright test --config e2e/ui.config.ts) >"$2" 2>&1
}

reset_config
if run_spec ui.spec.ts "$scratch/ui.log"; then browser_status=0; else browser_status=1; fi
while IFS= read -r line; do
  case "$line" in
    PASS\ *) pass "${line#PASS }" ;;
    FAIL\ *) fail "${line#FAIL }" ;;
    "     "*) printf '%s\n' "$line" | redact ;;
  esac
done <"$scratch/ui.log"
if [ "$browser_status" -ne 0 ] && ! grep -q '^FAIL ' "$scratch/ui.log"; then fail 'browser proof runner'; redact <"$scratch/ui.log" | tail -n 30; fi
if (cd "$repo_root" && go run ./cmd/threattracker config validate >/dev/null 2>"$scratch/validate.log"); then pass 'the config file written by the UI still validates'; else fail 'the config file written by the UI still validates'; redact <"$scratch/validate.log" | head -n 10; fi
# The record of UI saves: every one is a version made in the UI, and each has an audit row.
ui_versions=$(sql "SELECT count(*) FROM tt.config_versions WHERE origin='ui'")
ui_audits=$(sql "SELECT count(*) FROM tt.audit_log WHERE action IN ('dashboards.update','appearance.update')")
if [ "${ui_versions:-0}" -gt 0 ] && [ "${ui_audits:-0}" -ge "${ui_versions:-0}" ]; then pass "UI saves are recorded: $ui_versions config versions from the UI, $ui_audits audit rows"; else fail "UI saves are recorded (config versions from the UI: ${ui_versions:-?}, audit rows: ${ui_audits:-?})"; fi

# ── Negative proofs: the same checks against deliberately broken builds ───
# The positive run ends by signing out, which ends the seeded session: each
# negative run gets a fresh one for the same seeded account.
new_session() {
  TT_UI_SESSION=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
  export TT_UI_SESSION
  sql "INSERT INTO tt.sessions (id_hash, user_id, expires_at, reauth_at) SELECT sha256(convert_to('$TT_UI_SESSION', 'UTF8')), id, now() + interval '3 hours', now() FROM tt.users WHERE username='e2e'" >/dev/null
}
swap_break() {
  export TT_UI_IMAGE="$project-broken:local" TT_E2E_BREAK="$1"
  if ! { "${compose[@]}" up -d --no-deps --force-recreate web && "$repo_root/scripts/unlock.sh"; } >"$scratch/swap.log" 2>&1; then
    fail "start the broken build ($1)"; redact <"$scratch/swap.log" | tail -n 20; grep -n -A2 '^secrets' "$TT_CONFIG" | redact; return 1
  fi
  if ! poll 60 bash -c '[ "$(docker inspect -f "{{.State.Health.Status}}" "$0" 2>/dev/null)" = healthy ]' "$(cid web)"; then fail "the broken build ($1) did not become healthy"; return 1; fi
  if ! poll 20 check_session; then fail "the broken build ($1) rejected the seeded session"; return 1; fi
}
# expect_leak FAULT LABEL: the neg spec prints LEAK when its check failed on the broken build.
expect_leak() {
  neg_ran=$((neg_ran + 1))
  new_session
  if ! swap_break "$1"; then return; fi
  reset_config
  if TT_UI_NEG="$1" run_spec ui-neg.spec.ts "$scratch/neg-$1.log" && grep -q '^LEAK ' "$scratch/neg-$1.log"; then
    pass "negative: $2"
  else
    fail "negative: $2 (the broken build was not caught)"; redact <"$scratch/neg-$1.log" | tail -n 8
  fi
}
if [ -n "${TT_UI_SKIP_NEG:-}" ]; then echo "negative proofs skipped (TT_UI_SKIP_NEG is set; a full run never sets it)"; exit "$([ "$failed" -eq 0 ] && echo 0 || echo 1)"; fi
echo "negative: building the deliberately broken image"
if docker build -q --build-arg GO_TAGS=brokensrc -t "$project-broken:local" "$repo_root" >"$scratch/nb.log" 2>&1; then pass 'build the deliberately broken image'; else fail 'build the deliberately broken image'; redact <"$scratch/nb.log" | tail -n 20; exit 1; fi
expect_leak dash-csrf 'with the CSRF check removed a write with no token changes dashboards and appearance'
expect_leak dash-doublewrite 'with a second save after each change one drag makes two config versions (the one-row-per-gesture check fails)'
expect_leak dash-noevent 'without the config change notice a hand edit never reaches the open page'
expect_leak dash-theme-nowrite 'with the theme write removed the choice never reaches the file'
expect_leak dash-noconflict 'without the hash check a stale save overwrites the newer file'
expect_leak csp-inline 'with an inline style in the page the CSP reports a violation (the zero-violation check fails)'
printf 'negative proofs executed: %s (expected %s)\n' "$neg_ran" "$neg_expected"
if [ "$neg_ran" -eq "$neg_expected" ]; then pass "every negative proof ran ($neg_ran of $neg_expected)"; else fail "negative proofs executed: $neg_ran, expected $neg_expected"; fi

[ "$failed" -eq 0 ]
