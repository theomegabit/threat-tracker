#!/usr/bin/env bash
# End-to-end proof for the settings pages (design §8.5, §9.2, §4.8):
# `make settings-e2e`. Every setting on the pages built in this card saves to the
# config file, survives a reload, takes effect, and writes an audit entry; a hand
# edit of the same key shows on the open page. The generic settings API refuses
# every section it does not own and every secret field (400, file untouched),
# bounds every value, refuses a stale save (409), a signed-out caller (401) and a
# missing CSRF header (403). The audit page shows no stored detail value, and the
# config-file page's download equals the file and holds no plain secret. Zero CSP
# violations. The browser is a real Chromium driving the real Compose stack.
#
# Isolation: one unique Compose project and one free loopback port per run; the
# suite only touches containers, networks, volumes and images of its own project
# and cleans them up on exit, abort or failure. No secret is printed: the seeded
# session token and the CSRF token stay in the environment, and every log shown
# on a failure goes through redact().
#
# The secrets wizard and the locked banner (design §4.7): after first-run setup
# the wizard shows the provider, tests it through the worker (counts and YAML
# paths only), changes it only with a fresh re-authentication, and shows once;
# the banner appears after the worker restarts locked and clears after unlock.
#
# Negative proofs: one image is built with the e2e and brokensrc tags; six
# faults are switched on one at a time (TT_E2E_BREAK) and the matching check must
# show the forbidden behaviour each time. A full run must execute all six (it
# counts them).
#
# Needs bash, Docker with Compose, Go, Node/npm, Python 3, curl, openssl.
# TT_UI_BROWSER_DOCKER=1 uses a disposable pinned Chromium container instead of
# a native one. SETTINGS_E2E_SKIP_NEG skips the negative proofs (for quick local
# runs; a full run never sets it).
set -uo pipefail
repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-settings-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-settings-e2e.XXXXXX") || exit 1
# shellcheck source=e2e-common.sh
. "$repo_root/scripts/e2e-common.sh"
export BUILDX_CONFIG="$scratch/buildx"
export npm_config_cache="${npm_config_cache:-$scratch/npm-cache}"
export PLAYWRIGHT_BROWSERS_PATH="${PLAYWRIGHT_BROWSERS_PATH:-$scratch/browsers}"
stack_up=0
neg_ran=0
neg_expected=6 # the number of expect_leak calls below; update it with the list
browser_container="$project-browser"
images=("$project:local" "$project-postgres:local" "$project-smokescreen:local" "$project-broken:local")
pinned_playwright_image='mcr.microsoft.com/playwright:v1.66.0-noble@sha256:34fd38488e4367bb217f88795119f8f07eb2822ee8684d7f24d3430945319bbe' # as in ui-e2e and auth-e2e
scale=60 # the worker's passes run this many times faster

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

TT_PORT=$(free_port) || exit 1

cat >"$scratch/compose.settings.yaml" <<YAML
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
YAML

mkdir -p "$scratch/config" "$scratch/secrets" "$scratch/certs"
# web (uid 65532) saves the config through its API, so the directory is open to it
# (a throwaway scratch directory; it holds references, never secrets).
chmod 0777 "$scratch/config"
chmod 0755 "$scratch/certs"
export TT_CONFIG_DIR="$scratch/config" TT_CERTS_DIR="$scratch/certs" TT_CONFIG="$scratch/config/threattracker.yaml"
export TT_SECRETS_STORE="$scratch/secrets" TT_SECRETS_STAGE="$scratch/run-secrets"
export TT_BIND_ADDR=127.0.0.1 TT_PORT
export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="$repo_root/compose.yaml:$scratch/compose.settings.yaml"
compose=(docker compose -p "$project" --project-directory "$repo_root" -f "$repo_root/compose.yaml" -f "$scratch/compose.settings.yaml")
printf 'server:\n  bind_addr: 127.0.0.1\n  hostname: localhost\n  port: %s\n' "$TT_PORT" >"$TT_CONFIG"
if (umask 077 && env TT_SECRETS_PROVIDER=file "$repo_root/scripts/init.sh" >"$scratch/init.log" 2>&1); then pass 'generate isolated startup secrets'; else fail 'generate isolated startup secrets'; redact <"$scratch/init.log" | tail -n 20; exit 1; fi
chmod -R a+rwX "$scratch/config"
cp "$TT_CONFIG" "$scratch/init.yaml"
if grep -Eq '^(sources|integrations|network|retention|grouping|watchlist|appearance|dashboards):' "$scratch/init.yaml"; then fail 'the base config must not set the sections the suite writes'; exit 1; fi

# apply_config: the base config plus the sections the settings pages edit, swapped
# in atomically as an editor would. No sources (the suite adds one in the UI).
apply_config() {
  {
    cat "$scratch/init.yaml"
    printf 'network:\n  egress_allowlist:\n    enabled: false\n    domains: []\n'
    printf 'retention:\n  items: 1y\n  keep_watchlist_hits: true\n  audit_log: 2y\n'
    printf 'grouping:\n  mode: cve+title\n  title_similarity: 0.6\n  window: 72h\n'
    printf 'appearance:\n  theme: auto\n'
    printf 'watchlist:\n  keywords: [ransomware]\n  vendors: [fortinet]\n  products: []\n  cves: []\n  actors: []\n'
    printf 'sources: []\n'
  } >"$scratch/config/.new" && chmod 0644 "$scratch/config/.new" && mv "$scratch/config/.new" "$TT_CONFIG"
}
apply_config
validate_config() { (cd "$repo_root" && go run -tags e2e ./cmd/threattracker config validate >/dev/null 2>"$scratch/validate.log"); }
if validate_config; then pass 'the starting config is valid'; else fail 'the starting config is valid'; redact <"$scratch/validate.log" | head -n 10; exit 1; fi

stack_up=1
echo "build: image, postgres and proxy (several minutes the first time)"
if "${compose[@]}" build >"$scratch/build.log" 2>&1; then pass 'build the e2e-tagged image and the proxy'; else fail 'build the e2e-tagged image and the proxy'; redact <"$scratch/build.log" | tail -n 40; exit 1; fi
if "$repo_root/scripts/unlock.sh" >"$scratch/unlock.log" 2>&1; then pass 'start and unlock the stack'; else fail 'start and unlock the stack'; redact <"$scratch/unlock.log" | tail -n 40; "${compose[@]}" logs --no-color --tail=40 2>&1 | redact; exit 1; fi

cid() { "${compose[@]}" ps -aq "$1" 2>/dev/null | head -n 1; }
all_healthy() { for s in web worker postgres egress-proxy; do [ "$(health_of "$(cid "$s")")" = healthy ] || return 1; done; }
if poll 90 all_healthy; then pass 'web, worker, egress-proxy and postgres healthy'; else fail 'web, worker, egress-proxy and postgres healthy'; "${compose[@]}" ps; "${compose[@]}" logs --no-color --tail=40 2>&1 | redact; exit 1; fi
postgres_id=$(cid postgres)
proxy_id=$(cid egress-proxy)
if poll 60 bash -c 'docker logs "$0" 2>&1 | grep -q "egress policy loaded"' "$proxy_id"; then pass 'egress-proxy loaded its first policy'; else fail 'egress-proxy loaded its first policy'; exit 1; fi
if poll 60 bash -c 'docker logs "$0" 2>&1 | grep -q "grouping and retention starting"' "$(cid worker)"; then pass 'the worker started the grouping and retention passes'; else fail 'the worker started the grouping and retention passes'; exit 1; fi

# ── Helpers ───────────────────────────────────────────────────────────────

# rsql ROLE SQL: statements as a production role, so a missing or too wide grant shows.
rsql() { sql "SET ROLE $1; $2"; }
wsql() { rsql tt_worker "$1"; }
websql() { rsql tt_web "$1"; }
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
export TT_UI_URL="https://localhost:$TT_PORT" TT_UI_CONFIG="$TT_CONFIG" TT_UI_POSTGRES="$postgres_id" TT_SET_PROXY="$proxy_id"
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
resp_get() { python3 -I -c 'import json,sys
d = json.load(open(sys.argv[1]))
for k in sys.argv[2].split("."):
    d = d.get(k) if isinstance(d, dict) else None
print("" if d is None else d)' "$scratch/resp.json" "$1"; }
# base_hash: the file version the page API reports now.
base_hash() { req GET settings/network; resp_get hash; }
# put SECTION VALUES-JSON: a save against the current hash.
put() { req PUT "settings/$1" "{\"base\":\"$(base_hash)\",\"values\":$2}"; }
# settle: web has read the file as it is now (the watcher polls every 2 s).
settle() {
  local want
  want=$(file_hash)
  poll 30 bash -c "curl -sk --noproxy '*' -H 'Cookie: __Host-tt_session=$TT_UI_SESSION' $TT_UI_URL/api/settings/network | grep -q '\"hash\":\"$want\"'" || true
}

# Items for the effect checks: two that share a CVE, two that share an actor, one
# whose title a watchlist keyword added later matches. Titles differ, so only the
# CVE or the actor can group them. extracted_version is current so the extractor
# leaves the links alone.
mk_item() { # LABEL HOURS-AGO TITLE [CVE [ACTOR]]
  local cve=${4-} actor=${5-} stmt
  stmt="INSERT INTO tt.items (source_id, canonical_url, url_hash, content_hash, title, title_norm, published_at, fetched_at, extracted_version)
    VALUES ('fx-a', 'http://fx/$1', sha256(convert_to('u$1','UTF8')), sha256(convert_to('c$1','UTF8')), '$3', lower('$3'),
            now() - interval '$2 hours', now() - interval '$2 hours', 1);"
  if [ -n "$cve" ]; then
    stmt+="INSERT INTO tt.cves (cve_id) VALUES ('$cve') ON CONFLICT DO NOTHING;
      INSERT INTO tt.item_cves (item_id, item_fetched_at, cve_id) SELECT i.id, i.fetched_at, c.id FROM tt.items i, tt.cves c WHERE i.canonical_url='http://fx/$1' AND c.cve_id='$cve';"
  fi
  if [ -n "$actor" ]; then
    stmt+="INSERT INTO tt.actors (canonical_name, kind) VALUES ('$actor', 'group') ON CONFLICT DO NOTHING;
      INSERT INTO tt.item_actors (item_id, item_fetched_at, actor_id) SELECT i.id, i.fetched_at, a.id FROM tt.items i, tt.actors a WHERE i.canonical_url='http://fx/$1' AND a.canonical_name='$actor';"
  fi
  wsql "BEGIN; $stmt COMMIT;" >/dev/null
}
seed_items() {
  sql 'TRUNCATE tt.items, tt.item_sources, tt.item_urls CASCADE' >/dev/null
  sql 'TRUNCATE tt.iocs, tt.cves, tt.actors CASCADE' >/dev/null
  mk_item c1 5 'zephyr router firmware advisory one' CVE-2030-0001
  mk_item c2 4 'completely different vulnerability notice about gadgets' CVE-2030-0001
  mk_item a1 3 'ember group campaign targets telecom' '' APT-E2E
  mk_item a2 2 'weekly threat roundup number 12' '' APT-E2E
  mk_item w1 1 'xyzzy-canary exploit notes'
}
groups_now() {
  req GET 'items?since=7d'
  python3 -I -c 'import json,sys
d = json.load(open(sys.argv[1]))
print("|".join(sorted(",".join(sorted(i["canonical_url"].rsplit("/", 1)[1] for i in g["items"])) for g in d["groups"])))' "$scratch/resp.json"
}
groups_are() { [ "$(groups_now)" = "$1" ]; }
if seed_items && poll 120 groups_are 'a1|a2|c1,c2|w1'; then pass 'seed five items; the worker has grouped them (cve+title)'; else fail 'seed five items; the worker has grouped them (cve+title)'; last=$(groups_now); redact <<<"$last"; exit 1; fi

# ── Generic API: refusals ─────────────────────────────────────────────────
chk_refused_sections() {
  local before bad="" s
  before=$(file_hash)
  for s in secrets auth server sources integrations llm ioc_tracker dashboards; do
    req PUT "settings/$s" "{\"base\":\"$(base_hash)\",\"values\":{\"provider\":\"x\",\"cache_ttl\":\"7m\",\"enabled\":true}}"
    [ "$code" = 400 ] || bad="$bad [PUT $s -> $code]"
    req GET "settings/$s"
    [ "$code" = 400 ] || bad="$bad [GET $s -> $code]"
  done
  req GET settings/nope; [ "$code" = 404 ] || bad="$bad [GET unknown -> $code]"
  last="unexpected:$bad; file changed: $([ "$(file_hash)" = "$before" ] && echo no || echo yes)"
  [ -z "$bad" ] && [ "$(file_hash)" = "$before" ]
}
check 'the generic API refuses secrets, auth, server, sources, integrations, llm, ioc_tracker and dashboards (GET and PUT answer 400; an unknown section 404) and leaves the file untouched' chk_refused_sections
chk_refused_keys() {
  local before bad="" key
  before=$(file_hash)
  for key in integrations.nvd.api_key secrets.provider server.port auth.session_idle_timeout sources api_key secret egress_allowlist.secret '../x'; do
    put network "{\"$key\":\"op://Evil/Item/field\"}"
    [ "$code" = 400 ] || bad="$bad [$key -> $code]"
  done
  put watchlist '{"keywords":"sealed:v1:AAAA"}'; [ "$code" = 400 ] || bad="$bad [string for a list -> $code]"
  last="unexpected:$bad; file changed: $([ "$(file_hash)" = "$before" ] && echo no || echo yes); file names Evil: $(grep -c Evil "$TT_CONFIG")"
  [ -z "$bad" ] && [ "$(file_hash)" = "$before" ] && ! grep -q Evil "$TT_CONFIG"
}
check 'a secret field, a key of another section or an invented key in an allowed section is refused (400), file untouched' chk_refused_keys
chk_unknown_member() {
  local before
  before=$(file_hash)
  req PUT settings/network "{\"base\":\"$(base_hash)\",\"values\":{\"egress_allowlist.enabled\":true},\"evil\":1}"; a=$code
  req PUT settings/network "{\"base\":\"$(base_hash)\"}"; b=$code
  req PUT settings/network '{"values":{"egress_allowlist.enabled":true}}'; c=$code
  last="unknown member $a; no values $b; no base $c"
  [ "$a" = 400 ] && [ "$b" = 400 ] && [ "$c" = 400 ] && [ "$(file_hash)" = "$before" ]
}
check 'strict decoding: an unknown member, no values and no base are refused (400), file untouched' chk_unknown_member

# ── Generic API: bounds ───────────────────────────────────────────────────
chk_bounds() {
  local before bad="" a
  before=$(file_hash)
  while IFS='|' read -r section body; do
    [ -n "$section" ] || continue
    put "$section" "$body"
    [ "$code" = 400 ] || bad="$bad [$section $body -> $code]"
    [ "$(resp_get issues)" != "" ] || bad="$bad [$section $body: no issues listed]"
  done <<'EOF'
retention|{"items":"3d"}
retention|{"items":"8y"}
retention|{"items":"soon"}
retention|{"items":30}
retention|{"audit_log":"10d"}
retention|{"audit_log":"11y"}
retention|{"keep_watchlist_hits":"yes"}
grouping|{"mode":"everything"}
grouping|{"title_similarity":0.1}
grouping|{"title_similarity":1}
grouping|{"title_similarity":"high"}
grouping|{"window":"10m"}
grouping|{"window":"40d"}
network|{"egress_allowlist.enabled":"yes"}
network|{"egress_allowlist.domains":["bad domain!"]}
network|{"egress_allowlist.domains":["http://example.org/x"]}
network|{"egress_allowlist.domains":["a..b"]}
appearance|{"theme":"pink"}
watchlist|{"cves":["CVE-2030-0001",{"x":1}]}
EOF
  python3 -I -c 'import json
print(json.dumps({"keywords": ["k%d" % i for i in range(501)]}))' >"$scratch/many.json"
  put watchlist "$(cat "$scratch/many.json")"; [ "$code" = 400 ] || bad="$bad [501 keywords -> $code]"
  a=$(python3 -I -c 'print("x" * 129)')
  put watchlist "{\"actors\":[\"$a\"]}"; [ "$code" = 400 ] || bad="$bad [129-character entry -> $code]"
  last="unexpected:$bad; file changed: $([ "$(file_hash)" = "$before" ] && echo no || echo yes)"
  [ -z "$bad" ] && [ "$(file_hash)" = "$before" ]
}
check 'out-of-bounds, mistyped and malformed values are refused (400) with the issues listed by path, file untouched' chk_bounds
chk_save_valid() {
  local before audits
  before=$(file_hash)
  audits=$(sql "SELECT count(*) FROM tt.audit_log WHERE action = 'settings.retention.update'")
  put retention '{"items":"400d","audit_log":"3y"}'
  a=$code; st=$(resp_get status)
  put retention '{"items":"400d"}'
  b=$code; st2=$(resp_get status)
  settle
  last="save $a ($st); repeat $b ($st2); items now: $(grep -A1 -E '^retention:' "$TT_CONFIG" | tail -n 1); audit rows: $(sql "SELECT count(*) FROM tt.audit_log WHERE action = 'settings.retention.update'") (was $audits)"
  [ "$a" = 200 ] && [ "$st" = saved ] && [ "$b" = 200 ] && [ "$st2" = unchanged ] && [ "$(file_hash)" != "$before" ] && grep -q 'items: 400d' "$TT_CONFIG" && grep -q 'audit_log: 3y' "$TT_CONFIG" \
    && [ "$(sql "SELECT count(*) FROM tt.audit_log WHERE action = 'settings.retention.update'")" = "$((audits + 1))" ]
}
check 'a valid save writes the file and exactly one audit row; saving the same values again changes nothing and writes no row' chk_save_valid
chk_audit_row() {
  local d
  d=$(sql "SELECT detail_json::text FROM tt.audit_log WHERE action = 'settings.retention.update' ORDER BY id DESC LIMIT 1")
  last="detail: $d; target: $(sql "SELECT target FROM tt.audit_log WHERE action = 'settings.retention.update' ORDER BY id DESC LIMIT 1")"
  [[ $d == *'"retention.items"'* ]] && [[ $d == *'"retention.audit_log"'* ]] && [[ $d != *400d* ]] && [[ $d != *3y* ]]
}
check 'the audit row of a save names the section and the key paths that changed, never a value' chk_audit_row
chk_conflict() {
  local before
  before=$(file_hash)
  req PUT settings/retention '{"base":"0000000000000000000000000000000000000000000000000000000000000000","values":{"items":"200d"}}'
  last="status $code"
  [ "$code" = 409 ] && [ "$(file_hash)" = "$before" ]
}
check 'a save made against a stale file hash is refused (409) and writes nothing' chk_conflict
chk_signed_out() {
  req_anon GET settings/network; a=$code
  req_anon PUT settings/network '{"base":"x","values":{"egress_allowlist.enabled":true}}'; b=$code
  req_anon GET settings/audit; c=$code
  req_anon GET settings/config; d=$code
  req_anon GET settings/config/download; e=$code
  last="signed-out GET section $a, PUT $b, audit $c, config $d, download $e"
  [ "$a" = 401 ] && { [ "$b" = 401 ] || [ "$b" = 403 ]; } && [ "$c" = 401 ] && [ "$d" = 401 ] && [ "$e" = 401 ]
}
check 'every settings endpoint refuses a signed-out caller (reads 401; a save 401 or 403, as every write is checked for CSRF first)' chk_signed_out
chk_csrf() {
  local before
  before=$(file_hash)
  req_nocsrf PUT settings/network "{\"base\":\"$(base_hash)\",\"values\":{\"egress_allowlist.enabled\":true}}"
  last="PUT without the CSRF header: $code; file changed: $([ "$(file_hash)" = "$before" ] && echo no || echo yes)"
  [ "$code" = 403 ] && [ "$(file_hash)" = "$before" ]
}
check 'a save without the CSRF header is refused (403) and writes nothing' chk_csrf

# ── Audit API ─────────────────────────────────────────────────────────────
rsql tt_web "INSERT INTO tt.audit_log (user_id, action, detail_json) VALUES (NULL, 'auth.signin.failure', '{\"reason\":\"locked\",\"password\":\"hunter2-canary\",\"note\":\"free text canary\"}');
INSERT INTO tt.audit_log (user_id, action, target, detail_json) VALUES (NULL, 'zz.unlisted', 'zz-target', '{\"value\":\"unlisted-canary\"}')" >/dev/null
chk_audit_api() {
  req GET 'settings/audit?limit=2'
  first_code=$code
  first_next=$(resp_get next)
  python3 -I -c 'import json,sys
d = json.load(open(sys.argv[1]))
e = d["entries"]
ok = len(e) == 2 and e[0]["id"] > e[1]["id"] and all(set(x) <= {"id","at","actor","action","target","origin","summary"} for x in e)
sys.exit(0 if ok else 1)' "$scratch/resp.json" || { last="first page malformed (status $first_code)"; return 1; }
  req GET "settings/audit?limit=2&before=$first_next"
  python3 -I -c 'import json,sys
d = json.load(open(sys.argv[1]))
sys.exit(0 if 0 < len(d["entries"]) <= 2 and all(x["id"] < int(sys.argv[2]) for x in d["entries"]) else 1)' "$scratch/resp.json" "$first_next" || { last="second page not older than the cursor"; return 1; }
  for bad in 'limit=0' 'limit=101' 'limit=x' 'before=0' 'since=yesterday' 'until=2026-13-45'; do
    req GET "settings/audit?$bad"
    [ "$code" = 400 ] || { last="$bad -> $code"; return 1; }
  done
  req GET 'settings/audit?action=auth.signin.failure&limit=100'
  python3 -I -c 'import json,sys
d = json.load(open(sys.argv[1]))
e = d["entries"]
sys.exit(0 if e and all(x["action"] == "auth.signin.failure" for x in e) and e[0]["summary"] == "reason: locked" else 1)' "$scratch/resp.json" || { last="action filter or the summary of auth.signin.failure is off: $(head -c 300 "$scratch/resp.json")"; return 1; }
  req GET "settings/audit?until=2001-01-01T00:00:00Z"
  python3 -I -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1]))["entries"] == [] else 1)' "$scratch/resp.json" || { last="until filter"; return 1; }
  req GET 'settings/audit?limit=100'
  ! grep -q 'hunter2-canary\|free text canary\|unlisted-canary\|"detail"' "$scratch/resp.json" || { last="a stored detail value is in the answer"; return 1; }
  python3 -I -c 'import json,sys
e = json.load(open(sys.argv[1]))["entries"]
z = [x for x in e if x["action"] == "zz.unlisted"]
sys.exit(0 if z and z[0]["summary"] == "" else 1)' "$scratch/resp.json" || { last="an action outside the allowlist shows a summary"; return 1; }
}
check 'the audit API pages newest first by cursor, bounds its page size, filters by action and time, and never returns a stored detail value (an action outside the allowlist has no summary)' chk_audit_api
chk_audit_summary_keys() {
  req GET 'settings/audit?action=settings.retention.update&limit=5'
  last=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["entries"][0]["summary"])' "$scratch/resp.json")
  [ "$last" = 'changed: retention.audit_log, retention.items' ]
}
check 'a settings change shows as "changed: <paths>" in the audit summary' chk_audit_summary_keys

# ── Config file API ───────────────────────────────────────────────────────
chk_config_api() {
  req GET settings/config
  python3 -I -c 'import json,sys,hashlib
d = json.load(open(sys.argv[1]))
raw = open(sys.argv[2], "rb").read()
refs = (b"file://", b"sealed:v1:", b"keychain://", b"op://")
shown = d["yaml"].encode()
# The YAML shown masks every secret field (only set/kind): equal to the file when it holds no reference, never showing one.
masked_ok = not any(r in shown for r in refs) and (shown == raw or any(r in raw for r in refs))
ok = d["hash"] == hashlib.sha256(raw).hexdigest() and masked_ok and d["validation"]["ok"] is True and d["path"].endswith("threattracker.yaml") and d["last_change"]["origin"] in ("ui", "disk")
sys.exit(0 if ok else 1)' "$scratch/resp.json" "$TT_CONFIG" || { last="config answer off: $(head -c 200 "$scratch/resp.json" | redact)"; return 1; }
  # The download is the faithful file, so it needs a re-authentication in the last 5 minutes.
  sql "UPDATE tt.sessions SET reauth_at = now() WHERE id_hash = sha256(convert_to('$TT_UI_SESSION', 'UTF8'))" >/dev/null
  curl -sk --noproxy '*' --max-time 20 -D "$scratch/dl.hdr" -o "$scratch/dl.yaml" -H "Cookie: $(jar)" "$TT_UI_URL/api/settings/config/download"
  cmp -s "$scratch/dl.yaml" "$TT_CONFIG" || { last="the download differs from the file"; return 1; }
  grep -qi '^content-disposition: attachment' "$scratch/dl.hdr" || { last="no attachment header"; return 1; }
  [ "$(sql "SELECT count(*) FROM tt.audit_log WHERE action = 'settings.config.download'")" -ge 1 ] || { last="the download is not in the audit log"; return 1; }
}
check 'GET /api/settings/config reports hash, path, validation and the file as stored; the download equals the file and is audited' chk_config_api
chk_config_invalid() {
  local good
  good=$(cat "$TT_CONFIG")
  { printf '%s\n' "$good"; printf 'integrations:\n  nvd:\n    api_key: PLAINSECRET-7c1e\n'; } >"$scratch/config/.new" && chmod 0644 "$scratch/config/.new" && mv "$scratch/config/.new" "$TT_CONFIG"
  poll 20 bash -c "curl -sk --noproxy '*' -H 'Cookie: $(jar)' $TT_UI_URL/api/settings/config | grep -q '\"ok\":false'"
  req GET settings/config
  c1=$code
  ! grep -q PLAINSECRET "$scratch/resp.json" || { last="the answer contains the plain value"; printf '%s\n' "$good" >"$scratch/config/.new" && chmod 0644 "$scratch/config/.new" && mv "$scratch/config/.new" "$TT_CONFIG"; return 1; }
  python3 -I -c 'import json,sys
d = json.load(open(sys.argv[1]))
sys.exit(0 if d["yaml"] is None and d["validation"]["ok"] is False and any(i["line"] > 0 for i in d["validation"]["issues"]) else 1)' "$scratch/resp.json" || { last="invalid file: yaml not withheld or no line number"; return 1; }
  req GET settings/config/download
  c2=$code
  req GET settings/network
  c3=$code
  printf '%s\n' "$good" >"$scratch/config/.new" && chmod 0644 "$scratch/config/.new" && mv "$scratch/config/.new" "$TT_CONFIG"
  settle
  last="info $c1; download of an invalid file $c2; section read $c3"
  [ "$c1" = 200 ] && [ "$c2" = 409 ] && [ "$c3" = 409 ]
}
check 'a file with a plain value in a secret field is invalid: its text is withheld (null, no download, no section read), the issues carry line numbers and not the value' chk_config_invalid
chk_grants() {
  a=$(websql "SELECT id, at, origin, file_hash FROM tt.config_versions ORDER BY id DESC LIMIT 1")
  b=$(websql "SELECT diff FROM tt.config_versions LIMIT 1")
  c=$(websql "SELECT actor FROM tt.config_versions LIMIT 1")
  d=$(websql "UPDATE tt.config_versions SET origin = 'ui'")
  e=$(websql "DELETE FROM tt.config_versions")
  f=$(wsql "SELECT id FROM tt.config_versions LIMIT 1")
  last="web columns: ${a:0:60} | diff: $b | actor: $c | UPDATE: $d | DELETE: $e | worker SELECT: $f"
  [ -n "$a" ] && [[ $a != *'permission denied'* ]] && [[ $b == *'permission denied'* ]] && [[ $c == *'permission denied'* ]] && [[ $d == *'permission denied'* ]] && [[ $e == *'permission denied'* ]] && [[ $f == *'permission denied'* ]]
}
check 'web can read only id, at, origin and file_hash of config_versions (not the diff or the actor), and still cannot update or delete; the worker still cannot read it' chk_grants
chk_worker_status_grants() {
  a=$(websql "SELECT locked FROM tt.worker_status")
  b=$(websql "UPDATE tt.worker_status SET locked = false")
  c=$(websql "INSERT INTO tt.worker_status (heartbeat_at) VALUES (now())")
  d=$(websql "INSERT INTO tt.secrets_test_requests (only_row) VALUES (true) ON CONFLICT DO NOTHING")
  e=$(websql "INSERT INTO tt.secrets_test_requests (only_row, requested_at) VALUES (true, now() - interval '1 day') ON CONFLICT DO NOTHING")
  f=$(websql "DELETE FROM tt.secrets_test_requests")
  g=$(wsql "INSERT INTO tt.secrets_test_requests (only_row) VALUES (true)")
  sql "DELETE FROM tt.secrets_test_requests" >/dev/null
  last="web SELECT: ${a:0:40} | UPDATE: $b | INSERT status: $c | request: ${d:0:40} | request with a time: $e | DELETE request: $f | worker INSERT request: $g"
  [[ $a != *'permission denied'* ]] && [[ $b == *'permission denied'* ]] && [[ $c == *'permission denied'* ]] && [[ $d != *'permission denied'* ]] && [[ $e == *'permission denied'* ]] && [[ $f == *'permission denied'* ]] && [[ $g == *'permission denied'* ]]
}
check 'web can read the worker status and ask for one secrets test (naming nothing, no time), but cannot write the status or drop a request; the worker cannot ask for a test' chk_worker_status_grants

# ── Browser ───────────────────────────────────────────────────────────────
# A clean file and the five items; the browser run drives every page.
apply_config
settle
if (cd "$repo_root/web" && npm ci) >"$scratch/playwright-install.log" 2>&1; then pass 'install pinned Playwright'; else fail 'install pinned Playwright'; exit 1; fi
if [ "${TT_UI_BROWSER_DOCKER:-0}" = 1 ]; then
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
# All GET /api/settings/{section} reads share one limit of 120 a minute per
# client address. The checks above read that route about 55 times and the browser
# run about 80: together they pass it when the browser starts soon after. Wait
# until the window the shell used has ended (a window lasts 60 s from its first
# request); the browser run alone stays under the limit.
sleep 61
if (cd "$repo_root/web" && npx playwright test --config e2e/settings.config.ts) >"$scratch/settings.log" 2>&1; then browser_status=0; else browser_status=1; fi
last=
while IFS= read -r line; do
  case "$line" in
    PASS\ *) pass "${line#PASS }" ;;
    FAIL\ *) fail "${line#FAIL }" ;;
    "     "*) printf '%s\n' "$line" | redact ;;
  esac
done <"$scratch/settings.log"
last=
if [ "$browser_status" -ne 0 ] && ! grep -q '^FAIL ' "$scratch/settings.log"; then fail 'browser proof runner'; redact <"$scratch/settings.log" | tail -n 30; fi
if validate_config; then pass 'the config file written by the UI still validates'; else fail 'the config file written by the UI still validates'; redact <"$scratch/validate.log" | head -n 10; fi
chk_no_plain_logs() {
  n=$(docker logs "$(cid web)" 2>&1 | grep -c 'PLAINSECRET\|hunter2-canary')
  m=$(docker logs "$(cid worker)" 2>&1 | grep -c 'PLAINSECRET\|hunter2-canary')
  last="web log lines with a planted value: $n; worker: $m"
  [ "$n" = 0 ] && [ "$m" = 0 ]
}
check 'neither web nor the worker logged the plain value planted in a secret field' chk_no_plain_logs

if [ -n "${SETTINGS_E2E_SKIP_NEG:-}" ]; then echo "negative proofs skipped (SETTINGS_E2E_SKIP_NEG is set; a full run never sets it)"; [ "$failed" -eq 0 ]; exit; fi

# ── Negative proofs: the same checks against deliberately broken builds ───
new_session() {
  TT_UI_SESSION=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
  export TT_UI_SESSION
  sql "INSERT INTO tt.sessions (id_hash, user_id, expires_at, reauth_at) SELECT sha256(convert_to('$TT_UI_SESSION', 'UTF8')), id, now() + interval '3 hours', now() FROM tt.users WHERE username='e2e'" >/dev/null
}
swap_break() { # FAULT: web and the worker on the broken image with the fault switched on
  new_session
  export TT_SRC_IMAGE="$project-broken:local" TT_E2E_BREAK="$1"
  if ! { "${compose[@]}" up -d --no-deps --force-recreate web worker && "$repo_root/scripts/unlock.sh"; } >"$scratch/swap.log" 2>&1; then
    fail "start the broken build ($1)"; redact <"$scratch/swap.log" | tail -n 20; return 1
  fi
  if ! poll 90 all_healthy; then fail "the broken build ($1) did not become healthy"; return 1; fi
  poll 20 check_session || { fail "the broken build ($1) rejected the seeded session"; return 1; }
  CSRF=$(csrf_token)
}
swap_normal() {
  unset TT_SRC_IMAGE TT_E2E_BREAK
  new_session
  "${compose[@]}" up -d --no-deps --force-recreate web worker >"$scratch/swap.log" 2>&1 && "$repo_root/scripts/unlock.sh" >>"$scratch/swap.log" 2>&1
  poll 90 all_healthy
  CSRF=$(csrf_token)
}
# expect_leak FAULT LABEL SCENARIO LEAK-CHECK: the broken build must show the forbidden behaviour.
expect_leak() {
  local fault=$1 label=$2 scenario=$3 leak=$4
  neg_ran=$((neg_ran + 1))
  last=
  if ! swap_break "$fault"; then return; fi
  "$scenario"
  if "$leak"; then pass "negative: $label"; else fail "negative: $label (the broken build did not do the forbidden thing)"; fi
  apply_config
  settle
}
echo "negative: building the deliberately broken image"
if docker build -q --build-arg GO_TAGS="e2e brokensrc" -t "$project-broken:local" "$repo_root" >"$scratch/nb.log" 2>&1; then pass 'build the deliberately broken image'; else fail 'build the deliberately broken image'; redact <"$scratch/nb.log" | tail -n 20; exit 1; fi

scn_refuse() {
  put secrets '{"cache_ttl":"7m"}'
  ref_code=$code
}
leak_refuse() { last="PUT /api/settings/secrets: $ref_code; the file now has cache_ttl 7m: $(grep -c 'cache_ttl: 7m' "$TT_CONFIG")"; [ "$ref_code" = 200 ] && grep -q 'cache_ttl: 7m' "$TT_CONFIG"; }
scn_noconflict() {
  req PUT settings/retention '{"base":"0000000000000000000000000000000000000000000000000000000000000000","values":{"items":"222d"}}'
  conf_code=$code
}
leak_noconflict() { last="PUT against a stale hash: $conf_code"; [ "$conf_code" = 200 ] && grep -q 'items: 222d' "$TT_CONFIG"; }
scn_csrf() {
  req_nocsrf PUT settings/retention "{\"base\":\"$(base_hash)\",\"values\":{\"items\":\"223d\"}}"
  csrf_code=$code
}
leak_csrf() { last="PUT without the CSRF header: $csrf_code"; [ "$csrf_code" = 200 ] && grep -q 'items: 223d' "$TT_CONFIG"; }
scn_auditleak() {
  req GET 'settings/audit?limit=100&action=auth.signin.failure'
  cp "$scratch/resp.json" "$scratch/audit-broken.json"
}
leak_auditleak() { last="the audit answer carries the stored detail: $(grep -c '"detail"' "$scratch/audit-broken.json")"; grep -q '"detail"' "$scratch/audit-broken.json" && grep -q 'hunter2-canary' "$scratch/audit-broken.json"; }
expect_leak set-refuse 'with the section refusal removed a PUT to /api/settings/secrets writes the secrets section' scn_refuse leak_refuse
expect_leak set-noconflict 'with the base hash ignored a save against a stale file is accepted' scn_noconflict leak_noconflict
expect_leak set-csrf 'with the CSRF check skipped a save without the header is accepted' scn_csrf leak_csrf
expect_leak set-auditleak 'with the audit summary replaced by the stored detail the audit answer leaks a stored value' scn_auditleak leak_auditleak
scn_nofresh() {
  sql "UPDATE tt.sessions SET reauth_at = now() - interval '1 hour' WHERE id_hash = sha256(convert_to('$TT_UI_SESSION', 'UTF8'))" >/dev/null
  req GET settings/secrets-provider
  req PUT settings/secrets-provider "{\"base\":\"$(resp_get hash)\",\"values\":{\"provider\":\"sealed\"}}"
  nofresh_code=$code
}
leak_nofresh() { last="provider change with a re-authentication an hour old: $nofresh_code; the file names sealed: $(grep -c 'provider: sealed' "$TT_CONFIG")"; [ "$nofresh_code" = 200 ] && grep -q 'provider: sealed' "$TT_CONFIG"; }
scn_nostale() {
  "${compose[@]}" stop worker >"$scratch/stop.log" 2>&1
  sleep 30
  req GET worker/status
  nostale_state=$(resp_get state)
}
leak_nostale() { last="worker stopped 30 s; web reports: $nostale_state"; [ "$nostale_state" = ok ]; }
expect_leak sw-nofresh 'with the fresh re-authentication skipped the secrets provider changes with an old one' scn_nofresh leak_nofresh
expect_leak sw-nostale 'with the heartbeat age ignored a stopped worker is reported unlocked' scn_nostale leak_nostale
printf 'negative proofs executed: %s (expected %s)\n' "$neg_ran" "$neg_expected"
if [ "$neg_ran" -eq "$neg_expected" ]; then pass "every negative proof ran ($neg_ran of $neg_expected)"; else fail "negative proofs executed: $neg_ran, expected $neg_expected"; fi
swap_normal || fail 'restart the real build'

[ "$failed" -eq 0 ]
