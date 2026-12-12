#!/usr/bin/env bash
# Isolated HTTPS + browser proof. No tokens or request diagnostics are printed.
# TT_AUTH_BROWSER_DOCKER=1 uses disposable Chromium when native launch is restricted.
# Compatible with macOS bash 3.2 and stock macOS tools, Docker, Node and npm.
set -uo pipefail
repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-auth-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-auth-e2e.XXXXXX") || exit 1
export BUILDX_CONFIG="$scratch/buildx"
export npm_config_cache="${npm_config_cache:-$scratch/npm-cache}"
export PLAYWRIGHT_BROWSERS_PATH="${PLAYWRIGHT_BROWSERS_PATH:-$scratch/browsers}"
cat >"$scratch/compose.auth.yaml" <<YAML
services:
  web:
    image: $project:local
  worker:
    image: $project:local
  migrate:
    image: $project:local
  postgres:
    image: $project-postgres:local
  egress-proxy:
    image: $project-smokescreen:local
YAML
compose=(docker compose -p "$project" --project-directory "$repo_root" -f "$repo_root/compose.yaml" -f "$scratch/compose.auth.yaml")
browser_container="$project-browser"
passed=0
failed=0
pass() { passed=$((passed + 1)); printf 'PASS %s\n' "$1"; }
fail() { failed=$((failed + 1)); printf 'FAIL %s\n' "$1"; }
cleanup() {
  status=$?
  trap - EXIT
  if "${compose[@]}" down -v --remove-orphans >"$scratch/cleanup.log" 2>&1; then pass 'cleanup isolated compose project and volume'; else fail 'cleanup isolated compose project and volume'; fi
  if docker container inspect "$browser_container" >/dev/null 2>&1; then
    if docker rm -fv "$browser_container" >/dev/null 2>&1; then pass 'cleanup Chromium container'; else fail 'cleanup Chromium container'; fi
  fi
  docker image rm "$project:local" "$project-postgres:local" "$project-smokescreen:local" >/dev/null 2>&1 || true
  rm -rf "$scratch" "$repo_root/web/test-results"
  printf '%s passed, %s failed\n' "$passed" "$failed"
  if [ "$failed" -ne 0 ]; then status=1; fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -p "$scratch/config" "$scratch/secrets" "$scratch/certs"
# Close the allocation socket before Compose binds; no background process.
TT_PORT=$(node -e 'const n=require("node:net").createServer(); n.listen(0,"127.0.0.1",()=>{console.log(n.address().port);n.close()})') || exit 1
cat >"$scratch/config/threattracker.yaml" <<YAML
server:
  bind_addr: 127.0.0.1
  hostname: localhost
  port: $TT_PORT
auth:
  default_mode: passkey-only
  session_idle_timeout: 1m
  lockout:
    max_attempts: 2
    base_delay: 1s
YAML
export TT_CONFIG_DIR="$scratch/config" TT_CERTS_DIR="$scratch/certs"
export TT_SECRETS_STORE="$scratch/secrets" TT_SECRETS_STAGE="$scratch/run-secrets"
export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="$repo_root/compose.yaml:$scratch/compose.auth.yaml"
export TT_CONFIG="$scratch/config/threattracker.yaml" TT_BIND_ADDR=127.0.0.1 TT_PORT
export TT_AUTH_URL="https://localhost:$TT_PORT"
if make -s -C "$repo_root" breached-verify >"$scratch/breached.log" 2>&1; then pass 'offline pinned SecLists bundle and invariants'; else fail 'offline pinned SecLists bundle and invariants'; exit 1; fi
if env TT_SECRETS_PROVIDER=file "$repo_root/scripts/init.sh" >"$scratch/secrets.log" 2>&1; then pass 'generate isolated startup secrets'; else fail 'generate isolated startup secrets'; exit 1; fi
if "${compose[@]}" build >"$scratch/start.log" 2>&1 && "$repo_root/scripts/unlock.sh" >>"$scratch/start.log" 2>&1; then pass 'build and start healthy isolated HTTPS stack'; else fail 'build and start healthy isolated HTTPS stack'; tail -n 40 "$scratch/start.log" | redact; exit 1; fi
TT_AUTH_POSTGRES=$("${compose[@]}" ps -q postgres)
export TT_AUTH_POSTGRES
TT_AUTH_NETWORK="${project}_frontend"
export TT_AUTH_NETWORK
TT_AUTH_COMPOSE_OVERRIDE="$scratch/compose.auth.yaml"
TT_AUTH_PROJECT="$project"
export TT_AUTH_COMPOSE_OVERRIDE TT_AUTH_PROJECT
# Read the one intended log line privately. Never echo the value or raw logs.
TT_SETUP_TOKEN=
for _ in $(seq 1 30); do
  TT_SETUP_TOKEN=$("${compose[@]}" logs --no-color web 2>/dev/null | sed -n 's/.*"msg":"first-run setup token".*"setup_token":"\([^"]*\)".*/\1/p')
  [ -n "$TT_SETUP_TOKEN" ] && break
  sleep 1
done
export TT_SETUP_TOKEN
if [ "${#TT_SETUP_TOKEN}" -eq 43 ]; then pass 'web emits one first-run setup token'; else fail 'web emits one first-run setup token'; exit 1; fi
# Abandon passkey-only setup, discard the enrolment cookie, restart web and
# prove a fresh token can replace the credential-less account in the browser.
if node <<'JS'
const https=require('node:https');
const base=process.env.TT_AUTH_URL;
function request(path,body,cookie,csrf) { return new Promise((resolve,reject)=>{
 const r=https.request(base+path,{rejectUnauthorized:false,method:body?'POST':'GET',headers:{'Content-Type':'application/json',...(cookie?{Cookie:cookie}:{}),...(csrf?{'X-TT-CSRF':csrf}:{})}},res=>{
 let data='';res.on('data',b=>data+=b);res.on('end',()=>resolve({status:res.statusCode,headers:res.headers,body:JSON.parse(data)}));});r.on('error',reject);r.end(body?JSON.stringify(body):undefined);
});}
(async()=>{const pre=await request('/api/session');const result=await request('/api/setup',{token:process.env.TT_SETUP_TOKEN,username:'abandoned',password:''},pre.headers['set-cookie'][0].split(';')[0],pre.body.csrf);if(result.status!==200||!result.body.enrolment)process.exit(1);})().catch(()=>process.exit(1));
JS
then pass 'abandon passkey-only setup and discard enrolment cookie'; else fail 'abandon passkey-only setup and discard enrolment cookie'; exit 1; fi
old_token=$TT_SETUP_TOKEN
sed 's/default_mode: passkey-only/default_mode: password+passkey/' "$TT_CONFIG" >"$scratch/next.yaml"
cat "$scratch/next.yaml" >"$TT_CONFIG"
# A restarted web is locked (its secrets lived in a RAM volume), so unlock it.
if ! { "${compose[@]}" restart web && "$repo_root/scripts/unlock.sh"; } >"$scratch/restart.log" 2>&1; then fail 'restart abandoned setup'; exit 1; fi
for _ in $(seq 1 30); do
  TT_SETUP_TOKEN=$("${compose[@]}" logs --no-color web 2>/dev/null | sed -n 's/.*"msg":"first-run setup token".*"setup_token":"\([^"]*\)".*/\1/p' | tail -n 1)
  if [ -n "$TT_SETUP_TOKEN" ] && [ "$TT_SETUP_TOKEN" != "$old_token" ]; then break; fi
  sleep 1
done
if [ "${#TT_SETUP_TOKEN}" -eq 43 ] && [ "$TT_SETUP_TOKEN" != "$old_token" ]; then pass 'restart with no credential emits a new setup token'; else fail 'restart with no credential emits a new setup token'; exit 1; fi
unset old_token
export TT_SETUP_TOKEN
# Generate a real boundary-cost hash privately; the browser proves it verifies.
cat >"$scratch/phc.go" <<'GO'
package main
import (
  "encoding/base64"
  "fmt"
  "golang.org/x/crypto/argon2"
)
func main() {
  salt := []byte("0123456789abcdef")
  key := argon2.IDKey([]byte("Aster!dawn-forest-7359"), salt, 3, 131072, 4, 32)
  fmt.Printf("$argon2id$v=19$m=131072,t=3,p=4$%s$%s", base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
}
GO
if TT_AUTH_MAX_PHC=$(cd "$repo_root" && go run "$scratch/phc.go"); then export TT_AUTH_MAX_PHC; else fail 'generate valid boundary-cost PHC'; exit 1; fi
if (cd "$repo_root/web" && npm ci) >"$scratch/playwright-install.log" 2>&1; then pass 'install pinned Playwright'; else fail 'install pinned Playwright'; exit 1; fi
# Docker Chromium is optional for environments that cannot launch a native browser.
if [ "${TT_AUTH_BROWSER_DOCKER:-0}" = 1 ]; then
  browser_image='mcr.microsoft.com/playwright:v1.65.2-noble@sha256:d25b33f3d4d72b7cdc149823ebe8ced8df5d9cd2ceb543cfc92e1bfac071d2e5'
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
  if (cd "$repo_root/web" && npx playwright install chromium --only-shell) >"$scratch/chromium-install.log" 2>&1; then pass 'pinned native Chromium ready'; else fail 'pinned native Chromium ready'; exit 1; fi
fi
if (cd "$repo_root/web" && npx playwright test --config e2e/playwright.config.ts) >"$scratch/browser.log" 2>&1; then browser_status=0; else browser_status=1; fi
while IFS= read -r line; do
  case "$line" in
    PASS\ *) pass "${line#PASS }" ;;
    FAIL\ *) fail "${line#FAIL }" ;;
  esac
done <"$scratch/browser.log"
if [ "$browser_status" -ne 0 ] && ! grep -q '^FAIL ' "$scratch/browser.log"; then fail 'browser proof runner'; fi
unset TT_SETUP_TOKEN

# Exact values, independently fixed here so removing a server header is caught.
cat >"$scratch/expected-headers" <<'HEADERS'
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'
Strict-Transport-Security: max-age=63072000; includeSubDomains
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
HEADERS
printf '%s\n' 'Permissions-Policy: accelerometer=(), ambient-light-sensor=(), attribution-reporting=(), autoplay=(), battery=(), bluetooth=(), browsing-topics=(), camera=(), captured-surface-control=(), clipboard-read=(), clipboard-write=(), compute-pressure=(), cross-origin-isolated=(), deferred-fetch=(), deferred-fetch-minimal=(), display-capture=(), document-domain=(), encrypted-media=(), execution-while-not-rendered=(), execution-while-out-of-viewport=(), fullscreen=(), gamepad=(), geolocation=(), gyroscope=(), hid=(), identity-credentials-get=(), idle-detection=(), language-detector=(), local-fonts=(), local-network-access=(), magnetometer=(), microphone=(), midi=(), on-device-speech-recognition=(), otp-credentials=(), payment=(), picture-in-picture=(), private-aggregation=(), private-state-token-issuance=(), private-state-token-redemption=(), publickey-credentials-create=(self), publickey-credentials-get=(self), screen-wake-lock=(), serial=(), shared-storage=(), shared-storage-select-url=(), speaker-selection=(), storage-access=(), summarizer=(), sync-xhr=(), translator=(), usb=(), web-share=(), window-management=(), writer=(), xr-spatial-tracking=()' >>"$scratch/expected-headers"
curl --noproxy '*' -fsk --max-time 10 "$TT_AUTH_URL/" >"$scratch/served.html"
asset=$(sed -n 's/.*src="\(\/assets\/[^"]*\)".*/\1/p' "$scratch/served.html" | head -n 1)
if [ -n "$asset" ]; then pass 'real asset discovered from served HTML'; else fail 'real asset discovered from served HTML'; asset=/assets/missing.js; fi
for route in / /healthz /api/session /api/home /api/nope /missing-static "$asset"; do
  if ! curl --noproxy '*' -sk --http1.1 --max-time 10 -D - -o /dev/null "$TT_AUTH_URL$route" | awk 'tolower($0) !~ /^set-cookie:/' >"$scratch/headers"; then fail "HTTPS response $route"; continue; fi
  while IFS= read -r header; do
    name=${header%%:*}
    if tr -d '\r' <"$scratch/headers" | grep -Fx -- "$header" >/dev/null; then pass "$route exact $name"; else fail "$route exact $name"; fi
  done <"$scratch/expected-headers"
  case "$route" in
    /api/home) expected_status=401 ;;
    /api/nope|/missing-static) expected_status=404 ;;
    *) expected_status=200 ;;
  esac
  if grep " $expected_status " "$scratch/headers" >/dev/null; then pass "$route status $expected_status"; else fail "$route status $expected_status"; fi
  if grep -qi '^Access-Control-' "$scratch/headers"; then fail "$route no CORS"; else pass "$route no CORS"; fi
done
if [ "$(curl --noproxy '*' -s --max-time 5 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$TT_PORT/")" = 400 ]; then pass 'plain HTTP returns 400'; else fail 'plain HTTP returns 400'; fi
for route in /assets /assets/; do
  if [ "$(curl --noproxy '*' -sk --max-time 5 -o /dev/null -w '%{http_code}' "$TT_AUTH_URL$route")" = 404 ]; then pass "$route directory returns 404"; else fail "$route directory returns 404"; fi
done
if [ "$(curl --noproxy '*' -sk --max-time 5 -X POST -o /dev/null -w '%{http_code}' "$TT_AUTH_URL/")" = 405 ]; then pass 'static POST returns 405'; else fail 'static POST returns 405'; fi
if node - "$scratch/served.html" <<'JS'
const fs=require('node:fs');const html=fs.readFileSync(process.argv[2],'utf8');
if (/<style\b|\sstyle\s*=|<script(?![^>]*\bsrc=)[^>]*>/i.test(html)) process.exit(1);
JS
then pass 'served HTML has no inline scripts or styles'; else fail 'served HTML has no inline scripts or styles'; fi
[ "$failed" -eq 0 ]
