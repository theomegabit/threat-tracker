#!/usr/bin/env bash
# End-to-end proof for the grouping and retention card (design §7, §13, §4.2,
# §4.8): the three grouping modes give the expected groups (CVE-shared,
# title-similar inside the window, title-similar outside it, actor-shared, none),
# the mode and window in the URL override the config, hidden items are left out,
# a change of title_similarity or window takes effect (the worker computes the
# clusters again), the nightly retention job deletes the right items and their
# link rows and keeps watchlist hits (keyword, vendor) and ioc_hits items and
# drops an empty old partition, `keep_watchlist_hits: false` lets go of the
# watchlist hits but never of the ioc_hits item, audit rows past
# retention.audit_log go through their own function while the web role still
# cannot delete or update them, a signed-out request is refused, web stays
# read-only on what it queries, retention applies the protection setting stored
# in the database whatever its caller passes, only one of two workers runs the
# grouping engine (and the other takes over when it stops), and grouping a
# 10,000-item window answers well under a second.
#
# Fixture items are written directly with SQL as the role that owns them in
# production (tt_worker; users, sessions and hidden marks as tt_web; an old
# partition as tt_migrate), not through a feed: the card is about what happens
# to stored items. The worker's own passes (clusters, watchlist, retention) are
# the real ones. Time is compressed (the worker is built with the e2e tag): the
# retention job runs every 60 s instead of nightly, which the suite cannot
# prove (the 03:00 UTC slot is not exercised).
#
# Every key check has a negative twin that must FAIL against a deliberately
# broken build (tag brokengrp; the fault is chosen at run time with
# TT_E2E_BREAK, one image, several faults). No secret value is printed: logs
# shown on a failure go through redact(). Needs bash, Docker with Compose, Go,
# Python 3, curl and openssl. It publishes only the web port on a random free
# loopback port and touches only containers, networks, volumes and images of its
# own project (cleanup also runs on abort).

set -o pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-grouping-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-grouping-e2e.XXXXXX") || exit 1
export BUILDX_CONFIG="$scratch/buildx"
passed=0
failed=0
neg_ran=0       # negative proofs executed (expect_leak calls); a full run must end with neg_expected
neg_expected=15 # the number of expect_leak calls in this file; update it when a proof is added or removed
stack_up=0
last=
w2="$project-w2" # the second worker of the engine-lock scenario
images=("$project:local" "$project-postgres:local" "$project-smokescreen:local" "$project-broken:local")
scale=1440 # intervals run this many times faster (the nightly job: every 60 s)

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
  docker rm -f "$w2" >/dev/null 2>&1 || true
  if [ "$stack_up" -eq 1 ]; then
    if "${compose[@]}" down -v --remove-orphans >"$scratch/cleanup.log" 2>&1; then pass 'cleanup isolated compose project and volumes'; else fail 'cleanup isolated compose project and volumes'; fi
  fi
  give_back_scratch
  docker image rm "${images[@]}" >/dev/null 2>&1 || true
  left=$(docker ps -a -q --filter "label=com.docker.compose.project=$project" 2>/dev/null | wc -l | tr -d ' ')
  left_nets=$(docker network ls -q --filter "label=com.docker.compose.project=$project" 2>/dev/null | wc -l | tr -d ' ')
  left_vols=$(docker volume ls -q --filter "label=com.docker.compose.project=$project" 2>/dev/null | wc -l | tr -d ' ')
  left_imgs=$(docker image ls -q "$project*" 2>/dev/null | wc -l | tr -d ' ')
  left_helper=$(docker ps -a -q --filter "name=^$project-chown\$" --filter "name=^$w2\$" 2>/dev/null | wc -l | tr -d ' ')
  if [ "$left$left_nets$left_vols$left_imgs$left_helper" = 00000 ]; then pass 'no containers, networks, volumes or images of this run remain'; else fail "leftovers: containers=$left networks=$left_nets volumes=$left_vols images=$left_imgs helper=$left_helper"; fi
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

free_port() { python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
TT_PORT=$(free_port) || exit 1

cat >"$scratch/compose.grouping.yaml" <<YAML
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

mkdir -p "$scratch/config" "$scratch/certs" "$scratch/secrets"
export TT_CONFIG_DIR="$scratch/config" TT_CERTS_DIR="$scratch/certs" TT_CONFIG="$scratch/config/threattracker.yaml"
export TT_SECRETS_STORE="$scratch/secrets" TT_SECRETS_STAGE="$scratch/run-secrets"
export TT_BIND_ADDR=127.0.0.1 TT_PORT
export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="$repo_root/compose.yaml:$scratch/compose.grouping.yaml"
compose=(docker compose -p "$project" --project-directory "$repo_root" -f "$repo_root/compose.yaml" -f "$scratch/compose.grouping.yaml")
printf 'server:\n  bind_addr: 127.0.0.1\n  port: %s\n' "$TT_PORT" >"$TT_CONFIG"
chmod 0777 "$scratch/config"
chmod 0755 "$scratch/certs"

if (umask 077 && env TT_SECRETS_PROVIDER=file "$repo_root/scripts/init.sh" >"$scratch/init.log" 2>&1); then pass 'generate isolated startup secrets'; else fail 'generate isolated startup secrets'; redact <"$scratch/init.log" | tail -n 20; exit 1; fi
chmod -R a+rwX "$scratch/config"
cp "$TT_CONFIG" "$scratch/init.yaml"
if grep -Eq '^(sources|retention|grouping|watchlist):' "$scratch/init.yaml"; then fail 'the base config must not set sources, retention, grouping or watchlist (the suite appends them)'; exit 1; fi

# Settings the suite changes; apply_config writes them (with no sources) next to
# the base config, swapped in atomically as an editor would.
cfg_mode='cve+title' cfg_sim=0.6 cfg_window=72h cfg_items=7d cfg_keep=true cfg_audit=60d cfg_kw=ransomware
apply_config() {
  {
    cat "$scratch/init.yaml"
    printf 'retention:\n  items: %s\n  keep_watchlist_hits: %s\n  audit_log: %s\n' "$cfg_items" "$cfg_keep" "$cfg_audit"
    printf 'grouping:\n  mode: %s\n  title_similarity: %s\n  window: %s\n' "$cfg_mode" "$cfg_sim" "$cfg_window"
    printf 'watchlist:\n  keywords: [%s]\n  vendors: [fortinet]\n  products: []\n  cves: []\n  actors: []\n' "$cfg_kw"
    printf 'sources: []\n'
  } >"$scratch/config/.new" && chmod 0644 "$scratch/config/.new" && mv "$scratch/config/.new" "$TT_CONFIG"
}
apply_config
if (cd "$repo_root" && go run ./cmd/threattracker config validate >/dev/null 2>"$scratch/validate.log"); then pass 'the starting config is valid'; else fail 'the starting config is valid'; redact <"$scratch/validate.log" | head -n 10; exit 1; fi

stack_up=1
echo "build: image, postgres and proxy (several minutes the first time)"
if "${compose[@]}" build >"$scratch/build.log" 2>&1; then pass 'build the e2e-tagged image and the proxy'; else fail 'build the e2e-tagged image and the proxy'; redact <"$scratch/build.log" | tail -n 40; exit 1; fi
if "$repo_root/scripts/unlock.sh" >"$scratch/unlock.log" 2>&1; then pass 'start and unlock the stack'; else fail 'start and unlock the stack'; redact <"$scratch/unlock.log" | tail -n 40; "${compose[@]}" logs --no-color --tail=40 2>&1 | redact; exit 1; fi

cid() { "${compose[@]}" ps -aq "$1" 2>/dev/null | head -n 1; }
worker_id=$(cid worker)
proxy_id=$(cid egress-proxy)
postgres_id=$(cid postgres)
web_id=$(cid web)
health_of() { docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$1" 2>/dev/null; }
all_healthy() { for id in "$web_id" "$worker_id" "$proxy_id" "$postgres_id"; do [ "$(health_of "$id")" = healthy ] || return 1; done; }
if poll 90 all_healthy; then pass 'web, worker, egress-proxy and postgres healthy'; else fail 'web, worker, egress-proxy and postgres healthy'; "${compose[@]}" ps; "${compose[@]}" logs --no-color --tail=40 2>&1 | redact; exit 1; fi
if poll 30 bash -c 'docker logs "$0" 2>&1 | grep -q "grouping and retention starting"' "$worker_id"; then pass 'worker started the grouping and retention passes'; else fail 'worker started the grouping and retention passes'; docker logs --tail 20 "$worker_id" 2>&1 | redact; exit 1; fi

# ── Helpers ───────────────────────────────────────────────────────────────

# sql SQL: as the database superuser (checks and clean-up). rsql ROLE SQL: the
# same statements as a production role (SET ROLE), so a grant that is missing
# or too wide shows up as a permission error.
sql() { docker exec -i --user postgres "$postgres_id" psql -X -q -A -t -w -v ON_ERROR_STOP=1 -U postgres -d threattracker -c "$1" 2>&1 | tr -d '\r'; }
rsql() { sql "SET ROLE $1; $2"; }
wsql() { rsql tt_worker "$1"; }
sorted() { LC_ALL=C sort; }
# has TEXT: $last contains TEXT (a plain substring test, no pipe).
has() { case $last in *"$1"*) return 0 ;; esac; return 1; }

# ── Sessions for the HTTP checks ──────────────────────────────────────────
# The sign-in flows have their own suite (auth-e2e). Here two signed-in users and
# their sessions are written straight into the database as tt_web.
session=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
session2=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
seed_user() { # NAME SESSION
  rsql tt_web "INSERT INTO tt.users (username, auth_mode) VALUES ('$1', 'passkey-only');
INSERT INTO tt.webauthn_credentials (user_id, credential_id, public_key) SELECT id, '\\x0102030405', '\\x00' FROM tt.users WHERE username='$1';
INSERT INTO tt.sessions (id_hash, user_id, expires_at, reauth_at) SELECT sha256(convert_to('$2', 'UTF8')), id, now() + interval '3 hours', now() FROM tt.users WHERE username='$1'" >/dev/null
}
seed_user e2e "$session"
seed_user e2e-other "$session2"
base_url="https://127.0.0.1:$TT_PORT"
csrf=$(curl -sk --noproxy '*' --max-time 10 -H "Cookie: __Host-tt_session=$session" "$base_url/api/session" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("csrf",""))')
if [ -n "$csrf" ]; then pass 'a seeded signed-in session is accepted by web'; else fail 'a seeded signed-in session is accepted by web'; exit 1; fi
api_code=
# api PATH: a signed-in GET; the status lands in $api_code and the body in $last.
api() {
  api_code=$(curl -sk --noproxy '*' --max-time 20 -o "$scratch/api.out" -w '%{http_code}' -H "Cookie: __Host-tt_session=$session" -H "X-TT-CSRF: $csrf" "$base_url$1")
  last=$(cat "$scratch/api.out")
}
api_anon() { api_code=$(curl -sk --noproxy '*' --max-time 20 -o "$scratch/api.out" -w '%{http_code}' "$base_url$1"); last=$(cat "$scratch/api.out"); }

# groups_of PATH: the groups of an /api/items answer as text: the items of each
# group (labels, sorted, joined by ","), the groups sorted and joined by "|".
groups_of() {
  api "$1"
  last=$(printf '%s' "$last" | python3 -I -c '
import json, sys
d = json.load(sys.stdin)
lab = lambda i: i["canonical_url"].rsplit("/", 1)[1]
print("|".join(sorted(",".join(sorted(lab(i) for i in g["items"])) for g in d["groups"])))' 2>&1)
  [ "$api_code" = 200 ]
}
expect_groups() { # PATH EXPECTED
  groups_of "$1" || return 1
  [ "$last" = "$2" ]
}

# ── Fixtures ──────────────────────────────────────────────────────────────

# reset_data: no items, no links, no old partitions.
reset_data() {
  sql 'TRUNCATE tt.items, tt.item_sources, tt.item_urls CASCADE' >/dev/null
  sql 'TRUNCATE tt.iocs, tt.cves, tt.actors, tt.tracked_iocs CASCADE' >/dev/null
  for p in items_2020_01 items_2020_02; do
    sql "DO \$\$ BEGIN IF to_regclass('tt.$p') IS NOT NULL THEN ALTER TABLE tt.items DETACH PARTITION tt.$p; DROP TABLE tt.$p; END IF; END \$\$" >/dev/null
  done
}
# mk_item LABEL SOURCE HOURS-AGO TITLE [CVE [ACTOR]]: one stored item, as
# tt_worker, with its CVE and actor links, in one transaction. extracted_version
# is current so the extractor leaves the links alone.
mk_item() {
  local cve=${5-} actor=${6-} stmt
  stmt="INSERT INTO tt.items (source_id, canonical_url, url_hash, content_hash, title, title_norm, published_at, fetched_at, extracted_version)
    VALUES ('$2', 'http://fx/$1', sha256(convert_to('u$1','UTF8')), sha256(convert_to('c$1','UTF8')), '$4', lower('$4'),
            now() - interval '$3 hours', now() - interval '$3 hours', 1);"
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
# The grouping fixture: expected groups per mode are in the checks below.
seed_grouping() {
  reset_data
  mk_item c1 fx-a 5 'zephyr router firmware advisory one' CVE-2030-0001
  mk_item c2 fx-b 4 'completely different vulnerability notice about gadgets' CVE-2030-0001
  # t3 (the oldest) is inserted first: the engine clusters oldest first, so a
  # pass that sees t1 or t2 has always seen t3 too, however slow the seeding.
  mk_item t3 fx-a 120 'acme widget remote code execution flaw actively exploited'
  mk_item t1 fx-a 10 'acme widget remote code execution flaw actively exploited'
  mk_item t2 fx-a 8 'acme widget remote code execution flaw actively exploited in the wild'
  mk_item x1 fx-a 20 'quartz database injection bug disclosed' CVE-2030-0002
  mk_item x2 fx-a 18 'quartz database injection bug disclosed by researchers'
  mk_item x3 fx-b 19 'unrelated banking trojan campaign report' CVE-2030-0002
  mk_item h1 fx-a 17 'quartz database injection bug disclosed by researchers again'
  mk_item a1 fx-a 3 'ember group campaign targets telecom' '' APT-E2E
  mk_item a2 fx-b 2 'weekly threat roundup number 12' '' APT-E2E
  mk_item s1 fx-a 1 'lone blog post about backups'
  # e2e hides h1; e2e-other hides s1 (which e2e must still see).
  rsql tt_web "INSERT INTO tt.item_marks (user_id, item_id, item_fetched_at, hidden) SELECT u.id, i.id, i.fetched_at, true FROM tt.users u, tt.items i WHERE u.username='e2e' AND i.canonical_url='http://fx/h1';
    INSERT INTO tt.item_marks (user_id, item_id, item_fetched_at, hidden) SELECT u.id, i.id, i.fetched_at, true FROM tt.users u, tt.items i WHERE u.username='e2e-other' AND i.canonical_url='http://fx/s1'" >/dev/null
}
# settled PARAMS: the worker holds these settings and no item still needs its
# cluster computed or its watchlist checked.
settled() {
  [ "$(sql "SELECT params FROM tt.grouping_state")" = "$1" ] &&
    [ "$(sql "SELECT count(*) FROM tt.items i, tt.grouping_state s WHERE i.grouping_epoch = 0 OR (i.grouping_epoch < s.grouping_epoch AND i.fetched_at >= now() - interval '30 days') OR (i.watch_epoch < s.watch_epoch AND i.extracted_version >= s.extract_version)")" = 0 ]
}
params_default='sim=0.6000;window=259200s'

echo "scenario: grouping modes"
seed_grouping
poll 60 settled "$params_default" || true
cve_all='a1|a2|c1,c2|s1|t1,t2|t3|x1,x2,x3'
chk_modes_cve() { expect_groups '/api/items?since=7d&mode=cve%2Btitle' "$cve_all"; }
check 'cve+title: CVE-shared, title-similar and transitive items group; title-similar outside the window stays apart; hidden item left out' chk_modes_cve
chk_modes_actor() { expect_groups '/api/items?since=7d&mode=actor' 'a1,a2|c1|c2|s1|t1|t2|t3|x1|x2|x3'; }
check 'actor: the two items that share an actor group, the rest stand alone' chk_modes_actor
chk_modes_none() { expect_groups '/api/items?since=7d&mode=none' 'a1|a2|c1|c2|s1|t1|t2|t3|x1|x2|x3'; }
check 'none: every item on its own' chk_modes_none
chk_default_window() { expect_groups '/api/items' 'a1|a2|c1,c2|s1|t1,t2|x1,x2,x3'; }
check 'with no since the window is grouping.window (72h): the 5-day-old item is not listed; default mode is grouping.mode' chk_default_window
chk_plus_space() { expect_groups '/api/items?since=7d&mode=cve+title' "$cve_all"; }
check 'an unescaped "+" in mode=cve+title still means cve+title' chk_plus_space
chk_hidden_scope() { # e2e sees s1 (only e2e-other hid it) and not h1
  groups_of '/api/items?since=7d&mode=none' && has 's1' && ! has 'h1'
}
check "hidden marks are per user: another user's hidden item stays visible, the user's own is left out" chk_hidden_scope
chk_shape() {
  api '/api/items?since=7d&mode=cve%2Btitle'
  last=$(printf '%s' "$last" | python3 -I -c '
import json, sys
d = json.load(sys.stdin)
lab = lambda i: i["canonical_url"].rsplit("/", 1)[1]
g = {",".join(sorted(lab(i) for i in g["items"])): g for g in d["groups"]}
c, x = g["c1,c2"], g["x1,x2,x3"]
ok = (d["mode"] == "cve+title" and d["truncated"] is False
      and c["count"] == 2 and c["source_count"] == 2 and c["cves"] == ["CVE-2030-0001"] and c["actors"] == []
      and x["count"] == 3 and x["source_count"] == 2 and x["cves"] == ["CVE-2030-0002"]
      and g["t1,t2"]["source_count"] == 1
      and g["a1"]["key"].startswith("cve+title:")
      and set(c["items"][0]) == {"id", "title", "source", "canonical_url", "published_at", "fetched_at", "watchlist"}
      and c["newest_at"] == max(i["fetched_at"] for i in c["items"])
      and c["key"] == "cve+title:%d" % min(i["id"] for i in c["items"]))
print("shape ok" if ok else "shape wrong: " + json.dumps(c)[:300])' 2>&1)
  [ "$last" = 'shape ok' ]
}
check 'a group carries a stable key, count, distinct source count, newest time, its CVEs and its items' chk_shape
keys_now() { api '/api/items?since=7d'; printf '%s' "$last" | python3 -I -c 'import json,sys; print(json.dumps([[g["key"], g["count"], [i["id"] for i in g["items"]]] for g in json.load(sys.stdin)["groups"]]))'; }
chk_stable() { local a b; a=$(keys_now); b=$(keys_now); last="$a // $b"; [ -n "$a" ] && [ "$a" = "$b" ]; }
check 'the same request twice gives the same groups and keys' chk_stable
chk_paging() { # three groups a page: every group once, in the order of the unpaged answer
  local path='/api/items?since=7d&mode=none' cursor='' all='' page=''
  api "$path"
  all=$(printf '%s' "$last" | python3 -I -c 'import json,sys; print(",".join(g["key"] for g in json.load(sys.stdin)["groups"]))')
  local got=
  for _ in 1 2 3 4 5 6; do
    api "$path&limit=3${cursor:+&cursor=$cursor}"
    page=$(printf '%s' "$last" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(",".join(g["key"] for g in d["groups"]) + " " + d.get("next_cursor",""))')
    got+="${got:+,}${page% *}"
    cursor=${page##* }
    [ -n "$cursor" ] || break
  done
  last="all=$all got=$got"
  [ "$all" = "$got" ] && [ "$(printf '%s\n' "$all" | tr ',' '\n' | wc -l | tr -d ' ')" = 11 ]
}
check 'pagination: pages of 3 walk all 11 groups once, in order' chk_paging
chk_bounds() {
  local ok=1
  api '/api/items?since=90d'; [ "$api_code" = 400 ] || { ok=0; last="since=90d: $api_code"; }
  api '/api/items?since=banana'; [ "$api_code" = 400 ] || { ok=0; last="since=banana: $api_code"; }
  api '/api/items?limit=5000'; [ "$api_code" = 400 ] || { ok=0; last="limit=5000: $api_code"; }
  api '/api/items?mode=pairs'; [ "$api_code" = 400 ] || { ok=0; last="mode=pairs: $api_code"; }
  api '/api/items?cursor=zzz'; [ "$api_code" = 400 ] || { ok=0; last="cursor=zzz: $api_code"; }
  [ "$ok" = 1 ]
}
check 'bad since (over 30 days, not a time), limit, mode and cursor are refused with 400' chk_bounds
chk_anon() { api_anon '/api/items'; last="status $api_code"; [ "$api_code" = 401 ]; }
check 'a signed-out request to /api/items is refused (401)' chk_anon
chk_web_readonly() {
  local out
  out=$(rsql tt_web "UPDATE tt.items SET cluster_key = 'x' WHERE false" 2>&1; rsql tt_web "INSERT INTO tt.item_watch (item_id, item_fetched_at, reason) VALUES (1, now(), 'x')" 2>&1; rsql tt_web "DELETE FROM tt.item_watch WHERE false" 2>&1; rsql tt_web "UPDATE tt.grouping_state SET grouping_epoch = 1" 2>&1)
  last=$out
  [ "$(printf '%s' "$out" | grep -c 'permission denied')" = 4 ] && rsql tt_web "SELECT count(*) FROM tt.item_watch" >/dev/null 2>&1
}
check 'the web role can only read items, clusters and watchlist hits (writes are refused, SELECT works)' chk_web_readonly

echo "scenario: config changes"
chk_mode_config() { # grouping.mode in the file is the default; ?mode= overrides it
  cfg_mode=actor; apply_config
  poll 20 expect_groups '/api/items?since=7d' 'a1,a2|c1|c2|s1|t1|t2|t3|x1|x2|x3' && expect_groups '/api/items?since=7d&mode=none' 'a1|a2|c1|c2|s1|t1|t2|t3|x1|x2|x3' && expect_groups '/api/items?since=7d&mode=cve%2Btitle' "$cve_all"
}
check 'grouping.mode: actor in the file changes the default; ?mode= overrides it (no restart)' chk_mode_config
cfg_mode='cve+title'; apply_config
t_apart() { groups_of '/api/items?since=7d' && ! has 't1,t2'; }
t_together() { groups_of '/api/items?since=7d' && has 't1,t2'; }
cfg_window=1h; apply_config
poll 60 settled 'sim=0.6000;window=3600s' || true
check 'window 1h: the two similar titles 2 hours apart are no longer one group (clusters computed again, no restart)' t_apart
cfg_window=72h; apply_config
poll 60 settled "$params_default" || true
check 'window back to 72h: they group again' t_together
cfg_sim=0.95; apply_config
poll 60 settled 'sim=0.9500;window=259200s' || true
check 'title_similarity 0.95: similarity 0.84 no longer joins them' t_apart
cfg_sim=0.6; apply_config
poll 60 settled "$params_default" || true
check 'title_similarity back to 0.6: they group again' t_together
# A new item similar to an old one joins its cluster as it is stored.
mk_item t4 fx-a 0 'acme widget remote code execution flaw actively exploited'
poll 30 settled "$params_default" || true
chk_new_item() { groups_of '/api/items?since=7d' && has 't1,t2,t4'; }
check 'a new item with a similar title joins the existing cluster' chk_new_item

# ── Retention ─────────────────────────────────────────────────────────────

echo "scenario: retention"
reset_data
runs_n() { sql "SELECT count(*) FROM tt.retention_runs"; }
# wait_run N: a run recorded after the first N, finished ok.
wait_run() { [ "$(runs_n)" -gt "$1" ] && [ "$(sql "SELECT status FROM tt.retention_runs ORDER BY id DESC LIMIT 1")" = ok ]; }
run_once() { local n; n=$(runs_n); poll 150 wait_run "$n"; }
exists() { [ "$(sql "SELECT count(*) FROM tt.items WHERE canonical_url='http://fx/$1'")" = 1 ]; }
gone() { [ "$(sql "SELECT count(*) FROM tt.items WHERE canonical_url='http://fx/$1'")" = 0 ]; }
n_links() { sql "SELECT (SELECT count(*) FROM tt.item_cves) + (SELECT count(*) FROM tt.item_actors) + (SELECT count(*) FROM tt.item_techniques) + (SELECT count(*) FROM tt.item_iocs) + (SELECT count(*) FROM tt.item_marks) + (SELECT count(*) FROM tt.item_watch)"; }

# mk_old LABEL DAYS-AGO TITLE [SQL]: an old item with one link row of every
# kind (so the cascade is visible), plus extra SQL run in the same transaction.
mk_old() {
  wsql "BEGIN;
    INSERT INTO tt.items (source_id, canonical_url, url_hash, content_hash, title, title_norm, fetched_at, extracted_version)
      VALUES ('fx-old', 'http://fx/$1', sha256(convert_to('u$1','UTF8')), sha256(convert_to('c$1','UTF8')), '$3', lower('$3'), now() - interval '$2 days', 1);
    ${4-}
    COMMIT;" >/dev/null
}
old_links() { # label: techniques and an IOC link on the item, so a cascade has rows to remove
  printf "INSERT INTO tt.item_techniques (item_id, item_fetched_at, technique_id) SELECT id, fetched_at, 'T1059' FROM tt.items WHERE canonical_url='http://fx/%s';
    INSERT INTO tt.iocs (type, value_norm) VALUES ('ipv4', '198.51.100.%s') ON CONFLICT DO NOTHING;
    INSERT INTO tt.item_iocs (item_id, item_fetched_at, ioc_id, confidence, source) SELECT i.id, i.fetched_at, o.id, 0.5, 'regex' FROM tt.items i, tt.iocs o WHERE i.canonical_url='http://fx/%s' AND o.value_norm='198.51.100.%s';" "$1" "$2" "$1" "$2"
}
seed_retention() {
  # Old, no hit: deleted with its links.
  mk_old r_plain 40 'old advisory without any hit' "$(old_links r_plain 1)"
  # Old, "Ransomware" in the title (case-insensitive keyword): kept while keep_watchlist_hits.
  mk_old r_kw 40 'New RANSOMWARE gang leaks data' "$(old_links r_kw 2)"
  # Old, "ransomwares" is not the word "ransomware" (word boundary): deleted.
  mk_old r_kw_sub 40 'Preransomwares and ransomwarelike things' "$(old_links r_kw_sub 3)"
  # Old, its CVE belongs to the vendor Fortinet (NVD writes it as "Fortinet"): kept.
  mk_old r_vendor 40 'a firewall bug nobody names' "INSERT INTO tt.cves (cve_id, vendors, products) VALUES ('CVE-2031-0001', '{Fortinet}', '{fortios}') ON CONFLICT DO NOTHING;
    INSERT INTO tt.item_cves (item_id, item_fetched_at, cve_id) SELECT i.id, i.fetched_at, c.id FROM tt.items i, tt.cves c WHERE i.canonical_url='http://fx/r_vendor' AND c.cve_id='CVE-2031-0001';"
  # Old, linked to an ioc_hits row: kept always.
  rsql tt_web "INSERT INTO tt.users (username, auth_mode) VALUES ('e2e-ioc', 'passkey-only') ON CONFLICT DO NOTHING; INSERT INTO tt.tracked_iocs (type, value_norm, added_by) SELECT 'ipv4', '203.0.113.9', id FROM tt.users WHERE username='e2e-ioc'" >/dev/null
  mk_old r_ioc 40 'an old report on an indicator I track' "INSERT INTO tt.ioc_hits (tracked_ioc_id, kind, item_id) SELECT t.id, 'feed-mention', i.id FROM tt.tracked_iocs t, tt.items i WHERE t.value_norm='203.0.113.9' AND i.canonical_url='http://fx/r_ioc';"
  # Young: kept.
  mk_old r_young 2 'a young advisory without any hit'
  # Two old monthly partitions: the first holds one deletable item (so it
  # empties and is dropped), the second a watchlist hit (so it stays).
  # One transaction, so a retention run cannot find the new partitions empty.
  sql "BEGIN; SET LOCAL ROLE tt_migrate;
    CREATE TABLE tt.items_2020_01 PARTITION OF tt.items FOR VALUES FROM ('2020-01-01') TO ('2020-02-01');
    CREATE TABLE tt.items_2020_02 PARTITION OF tt.items FOR VALUES FROM ('2020-02-01') TO ('2020-03-01');
    SET LOCAL ROLE tt_worker;
    INSERT INTO tt.items (source_id, canonical_url, url_hash, content_hash, title, title_norm, fetched_at, extracted_version) VALUES
      ('fx-old', 'http://fx/r_p1', sha256('p1'), sha256('p1c'), 'ancient plain item', 'ancient plain item', '2020-01-15', 1),
      ('fx-old', 'http://fx/r_p2', sha256('p2'), sha256('p2c'), 'ancient ransomware item', 'ancient ransomware item', '2020-02-15', 1);
    COMMIT" >/dev/null
  # Audit rows: 100 and 70 days old (past 60d), 10 days old (kept).
  wsql "INSERT INTO tt.audit_log (at, action, target) VALUES (now() - interval '100 days', 'e2e-audit', 'old100'), (now() - interval '70 days', 'e2e-audit', 'old70'), (now() - interval '10 days', 'e2e-audit', 'new10')" >/dev/null
}
part_exists() { [ "$(sql "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='tt' AND c.relname='$1'")" = 1 ]; }
audit_left() { sql "SELECT string_agg(target, ',' ORDER BY target) FROM tt.audit_log WHERE action='e2e-audit'"; }
cfg_items=7d cfg_audit=60d cfg_keep=true; apply_config
seed_retention
links_before=$(n_links)
run_once || { fail 'a retention run finished ok'; "${compose[@]}" logs --no-color --tail=30 worker 2>&1 | redact; }
chk_ret_plain() { last="r_plain: $(sql "SELECT count(*) FROM tt.items WHERE canonical_url='http://fx/r_plain'")"; gone r_plain && gone r_kw_sub && gone r_p1; }
check 'retention deletes old items without a hit (a near-miss of a keyword is not a hit)' chk_ret_plain
chk_ret_kept() { exists r_kw && exists r_vendor && exists r_ioc && exists r_young && exists r_p2; }
check 'retention keeps a keyword hit, a vendor hit, an ioc_hits item and a young item' chk_ret_kept
chk_ret_cascade() {
  last="links before $links_before, after $(n_links)"
  # r_plain and r_kw_sub took their technique and IOC links (2 each) with them.
  [ "$(sql "SELECT count(*) FROM tt.item_techniques t WHERE NOT EXISTS (SELECT 1 FROM tt.items i WHERE i.id = t.item_id)")" = 0 ] &&
    [ "$(sql "SELECT count(*) FROM tt.item_iocs t WHERE NOT EXISTS (SELECT 1 FROM tt.items i WHERE i.id = t.item_id)")" = 0 ] &&
    [ "$(sql "SELECT count(*) FROM tt.item_techniques")" = 1 ] && [ "$(sql "SELECT count(*) FROM tt.item_iocs")" = 1 ]
}
check "retention removes the deleted items' link rows (only the kept keyword hit still has its technique and IOC links)" chk_ret_cascade
chk_watch_rows() { last=$(sql "SELECT string_agg(i.canonical_url || ' ' || w.reason, ', ' ORDER BY i.canonical_url) FROM tt.item_watch w JOIN tt.items i ON i.id = w.item_id"); has 'r_kw keyword:ransomware' && has 'r_vendor vendor:Fortinet'; }
check 'the watchlist hits are recorded with their reason (keyword:ransomware, vendor:Fortinet as the CVE spells it)' chk_watch_rows
chk_part() { last="2020_01: $(part_exists items_2020_01 && echo present || echo absent), 2020_02: $(part_exists items_2020_02 && echo present || echo absent)"; ! part_exists items_2020_01 && part_exists items_2020_02; }
check 'the emptied old partition is dropped; the one still holding a kept item stays' chk_part
chk_audit() { last=$(audit_left); [ "$last" = new10 ]; }
check 'audit rows past retention.audit_log (60d) are deleted, the newer one is kept' chk_audit
chk_run_row() {
  last=$(sql "SELECT sum(items_deleted) || ' ' || sum(partitions_dropped) || ' ' || sum(audit_deleted) || ' ' || count(*) FILTER (WHERE status <> 'ok' AND error_category IS NULL) FROM tt.retention_runs WHERE status = 'ok' OR status <> 'ok'")
  [ "$last" = '3 1 2 0' ]
}
check 'the run is recorded with counts and no error category (items 3, partition 1, audit 2, summed over the runs)' chk_run_row
chk_audit_run() { [ "$(sql "SELECT count(*) FROM tt.audit_log WHERE action='retention.run'")" -ge 1 ]; }
check 'the run is written to the audit log' chk_audit_run
chk_web_audit() {
  local out
  out=$(rsql tt_web "DELETE FROM tt.audit_log WHERE action='e2e-audit'" 2>&1; rsql tt_web "UPDATE tt.audit_log SET target='x' WHERE false" 2>&1; rsql tt_worker "DELETE FROM tt.audit_log WHERE action='e2e-audit'" 2>&1; rsql tt_web "SELECT tt.retention_delete_audit('60 days')" 2>&1)
  last=$out
  [ "$(printf '%s' "$out" | grep -c 'permission denied')" = 4 ] && [ "$(audit_left)" = new10 ]
}
check 'the web role cannot DELETE or UPDATE audit rows (nor run the retention function); the worker cannot DELETE them directly' chk_web_audit
chk_audit_floor() { last=$(rsql tt_worker "SELECT tt.retention_delete_audit('1 day')" 2>&1); has 'at least 30 days'; }
check 'the audit function refuses a cutoff under 30 days' chk_audit_floor

cfg_keep=false; apply_config
run_once || fail 'a second retention run finished ok'
chk_keep_false() { last="kw: $(exists r_kw && echo kept || echo gone), vendor: $(exists r_vendor && echo kept || echo gone), ioc: $(exists r_ioc && echo kept || echo gone)"; gone r_kw && gone r_vendor && exists r_ioc && exists r_young; }
check 'keep_watchlist_hits: false deletes the keyword and vendor hits but keeps the ioc_hits item and the young item' chk_keep_false
chk_part2() { ! part_exists items_2020_02; }
check 'with the watchlist hit gone, the second old partition is dropped as well' chk_part2
chk_ioc_links() { [ "$(sql "SELECT count(*) FROM tt.ioc_hits")" = 1 ]; }
check 'the ioc_hits row survives (it is the reason the item is kept)' chk_ioc_links

# ── Watchlist freshness: retention never deletes an item whose watchlist result
# is not provably current (the deletion function decides, inside its locks) ───

echo "scenario: watchlist freshness"
# keep_is t|f: the engine has published this protection setting (the direct calls
# below take it from the database, so they must wait for it).
keep_is() { [ "$(sql "SELECT keep_watchlist_hits FROM tt.grouping_state")" = "$1" ]; }
cfg_items=7d cfg_audit=60d cfg_keep=true cfg_kw=ransomware; apply_config
poll 60 keep_is t || fail 'the protection setting is published as true'
reset_data
hits_of() { sql "SELECT count(*) FROM tt.item_watch w JOIN tt.items i ON i.id = w.item_id WHERE i.canonical_url='http://fx/$1' AND w.reason='$2'"; }
# late_case: an old item that has not been extracted yet (its CVE link does not
# exist) but already carries the current watchlist epoch, as an evaluation
# before extraction would have left it. Retention is called, as tt_worker with
# keep_watchlist_hits true, in the same transaction, so nothing else can run
# between. The CVE's vendor is watched, so extraction will make it a hit.
late_case() {
  last=$(wsql "DO \$\$ DECLARE n bigint; c bigint; BEGIN
    INSERT INTO tt.cves (cve_id, vendors) VALUES ('CVE-2033-0001', '{Fortinet}') ON CONFLICT DO NOTHING;
    INSERT INTO tt.items (source_id, canonical_url, url_hash, content_hash, title, title_norm, text_sanitized, fetched_at, extracted_version, watch_epoch)
      VALUES ('fx-old', 'http://fx/r_late', sha256('late'), sha256('latec'), 'a quiet advisory', 'a quiet advisory', '<p>Details: CVE-2033-0001 is exploited.</p>', now() - interval '40 days', 0, (SELECT watch_epoch FROM tt.grouping_state));
    SELECT tt.retention_delete_items(interval '7 days', true, 1000) INTO n;
    SELECT count(*) INTO c FROM tt.items WHERE canonical_url = 'http://fx/r_late';
    RAISE NOTICE 'RESULT deleted=% exists=%', n, c;
  END \$\$")
}
chk_late_kept() { late_case; has 'deleted=0 exists=1'; }
check 'an old item not yet extracted (stamped current before its CVE link existed) is not deleted by a direct retention call' chk_late_kept
chk_late_hit() { [ "$(hits_of r_late vendor:Fortinet)" = 1 ]; }
check 'extraction links its CVE, the item is checked again and gets the vendor hit' poll 60 chk_late_hit
run_once || fail 'a retention run finished ok (late item)'
check 'the next retention run keeps the late-extracted item (it is a hit now)' exists r_late
# reset_case: an old, extracted item with a CVE whose vendors were empty, checked
# (current, no hit); the vendor then changes (enrichment), the trigger resets the
# item's epoch, and retention is called before it is evaluated again.
seed_reset() {
  reset_data
  mk_old r_reset 40 'a firewall note with no name' "INSERT INTO tt.cves (cve_id, vendors, products) VALUES ('CVE-2033-0002', '{}', '{}') ON CONFLICT DO NOTHING;
    INSERT INTO tt.item_cves (item_id, item_fetched_at, cve_id) SELECT i.id, i.fetched_at, c.id FROM tt.items i, tt.cves c WHERE i.canonical_url='http://fx/r_reset' AND c.cve_id='CVE-2033-0002';"
  poll 60 settled "$params_default"
}
reset_case() {
  last=$(wsql "DO \$\$ DECLARE n bigint; c bigint; BEGIN
    UPDATE tt.cves SET vendors = '{Fortinet}' WHERE cve_id = 'CVE-2033-0002';
    SELECT tt.retention_delete_items(interval '7 days', true, 1000) INTO n;
    SELECT count(*) INTO c FROM tt.items WHERE canonical_url = 'http://fx/r_reset';
    RAISE NOTICE 'RESULT deleted=% exists=%', n, c;
  END \$\$")
}
# Direct calls below pass their own 7-day cutoff; the worker's own runs are put out of the way.
cfg_items=1y; apply_config
seed_reset || fail 'the reset fixture settled'
chk_reset_kept() { reset_case; has 'deleted=0 exists=1'; }
check 'an item whose epoch a CVE vendor change reset is not deleted by a direct retention call (tt_worker, keep_watchlist_hits true) before it is checked again' chk_reset_kept
chk_reset_hit() { [ "$(hits_of r_reset vendor:Fortinet)" = 1 ]; }
check 'after the check it has the vendor hit' poll 60 chk_reset_hit
chk_null_args() {
  last=$(rsql tt_worker "SELECT tt.retention_delete_items('7 days', true, NULL)" 2>&1; rsql tt_worker "SELECT tt.retention_delete_audit('60 days', NULL)" 2>&1; rsql tt_worker "SELECT tt.retention_delete_items(NULL, true, 10)" 2>&1)
  [ "$(printf '%s' "$last" | grep -c 'must not be NULL')" = 3 ]
}
check 'both retention functions refuse NULL max_rows and older_than (the ignored keep_watchlist_hits argument is no longer checked: it has no effect)' chk_null_args

# The protection setting comes from the database: tt.grouping_state holds the
# value the engine published, and tt.retention_delete_items applies that one
# whatever its caller passes. An old item with a watchlist hit (current epoch)
# is deleted or kept by the stored setting alone.
seed_keepdb() {
  reset_data
  mk_old r_keepdb 40 'New RANSOMWARE gang leaks data again'
  wsql "INSERT INTO tt.item_watch (item_id, item_fetched_at, reason) SELECT id, fetched_at, 'keyword:ransomware' FROM tt.items WHERE canonical_url='http://fx/r_keepdb';
    UPDATE tt.items SET watch_epoch = (SELECT watch_epoch FROM tt.grouping_state) WHERE canonical_url='http://fx/r_keepdb'" >/dev/null
}
keepdb_case() { # CALLER-FLAG: a direct call as tt_worker passing this flag
  last=$(wsql "DO \$\$ DECLARE n bigint; c bigint; BEGIN
    SELECT tt.retention_delete_items(interval '7 days', $1, 1000) INTO n;
    SELECT count(*) INTO c FROM tt.items WHERE canonical_url = 'http://fx/r_keepdb';
    RAISE NOTICE 'RESULT deleted=% exists=%', n, c;
  END \$\$")
}
chk_keepdb_true() { cfg_keep=true; apply_config; poll 60 keep_is t || return 1; seed_keepdb; keepdb_case false; has 'deleted=0 exists=1'; }
check 'keep_watchlist_hits comes from the database: with true published, a direct call passing false keeps the old watch-hit item' chk_keepdb_true
chk_keepdb_false() { cfg_keep=false; apply_config; poll 60 keep_is f || return 1; seed_keepdb; keepdb_case true; has 'deleted=1 exists=0'; }
check 'and with false published, a direct call passing true deletes it (the stored setting decides in both directions)' chk_keepdb_false
cfg_keep=true; apply_config
poll 60 keep_is t || fail 'the protection setting is published as true again'

# The retention functions refuse REPEATABLE READ and SERIALIZABLE: a snapshot
# taken before their locks could not see an ioc_hits row committed after it.
seed_iso() {
  reset_data
  rsql tt_web "INSERT INTO tt.users (username, auth_mode) VALUES ('e2e-ioc', 'passkey-only') ON CONFLICT DO NOTHING; INSERT INTO tt.tracked_iocs (type, value_norm, added_by) SELECT 'ipv4', '203.0.113.9', id FROM tt.users WHERE username='e2e-ioc'" >/dev/null
  mk_old r_iso 40 'a quiet old note for the isolation proof'
  sql "UPDATE tt.items SET watch_epoch = (SELECT watch_epoch FROM tt.grouping_state) WHERE canonical_url = 'http://fx/r_iso'" >/dev/null
  # Let the engine finish with the item first: an engine update to it after the
  # snapshot would make REPEATABLE READ fail with a serialization error instead.
  poll 60 settled "$params_default" || true
}
# iso_case ISOLATION: as tt_worker, a transaction at that level takes its
# snapshot, another session commits an ioc_hits row for the old item, then the
# transaction calls retention. The call and its outcome are left in $last.
iso_case() {
  seed_iso
  last=$(docker exec -i --user postgres "$postgres_id" psql -X -q -A -t -w -U postgres -d threattracker 2>&1 <<SQL | tr -d '\r'
SET ROLE tt_worker;
BEGIN ISOLATION LEVEL $1;
SELECT count(*) > 0 FROM tt.items;
\\! psql -X -q -w -U postgres -d threattracker -c "INSERT INTO tt.ioc_hits (tracked_ioc_id, kind, item_id) SELECT t.id, 'feed-mention', i.id FROM tt.tracked_iocs t, tt.items i WHERE t.value_norm='203.0.113.9' AND i.canonical_url='http://fx/r_iso'"
SELECT 'RESULT deleted=' || tt.retention_delete_items('7 days', true, 1000);
COMMIT;
SQL
)
}
iso_ok_case() { # the same call in READ COMMITTED, rolled back
  seed_iso
  last=$(rsql tt_worker "BEGIN ISOLATION LEVEL READ COMMITTED; SELECT 'RESULT deleted=' || tt.retention_delete_items('7 days', true, 1000); ROLLBACK" 2>&1)
}
chk_iso_rc() { iso_ok_case; has 'deleted=1' && exists r_iso; }
check 'tt.retention_delete_items works in a READ COMMITTED transaction (the old item is deleted; rolled back here)' chk_iso_rc
chk_iso_rr() { iso_case 'REPEATABLE READ'; has 'READ COMMITTED' && ! has 'deleted=' && exists r_iso; }
check 'tt.retention_delete_items raises in a REPEATABLE READ transaction whose snapshot predates a committed ioc_hits row; the item stays' chk_iso_rr
chk_iso_ser() { iso_case SERIALIZABLE; has 'READ COMMITTED' && ! has 'deleted=' && exists r_iso; }
check 'tt.retention_delete_items raises in a SERIALIZABLE transaction' chk_iso_ser
chk_iso_audit() {
  last=$(rsql tt_worker "BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT tt.retention_delete_audit('60 days', 10); ROLLBACK" 2>&1)
  has 'READ COMMITTED'
}
check 'tt.retention_delete_audit raises in a REPEATABLE READ transaction' chk_iso_audit

# Audit retention is independent of deferred items. A raised extract_version in
# the state (as after a new extractor version) makes every item "not current":
# the old item is deferred, the audit rows past retention.audit_log still go.
seed_deferral() {
  reset_data
  mk_old r_def 40 'a deferred advisory with no hit'
  wsql "INSERT INTO tt.audit_log (at, action, target) VALUES (now() - interval '100 days', 'e2e-audit-d', 'old100'), (now() - interval '70 days', 'e2e-audit-d', 'old70'), (now() - interval '10 days', 'e2e-audit-d', 'new10')" >/dev/null
  sql 'UPDATE tt.grouping_state SET extract_version = 99' >/dev/null
}
deferred_run() { [ "$(runs_n)" -gt "$1" ] && [ "$(sql "SELECT status FROM tt.retention_runs ORDER BY id DESC LIMIT 1")" = deferred ]; }
cfg_items=7d; apply_config
n_before=$(runs_n)
seed_deferral
poll 150 deferred_run "$n_before" || fail 'a deferred retention run was recorded'
chk_def_item() { last=$(sql "SELECT count(*) FROM tt.retention_runs WHERE status='deferred' AND error_category='watch_pending' AND items_deferred = 1 AND audit_deleted = 2"); exists r_def && [ "$last" = 1 ]; }
check 'an old item without a current watchlist result is kept and the run records it as deferred (1 item, watch_pending), with its audit deletions (2)' chk_def_item
audit_left_d() { sql "SELECT string_agg(target, ',' ORDER BY target) FROM tt.audit_log WHERE action='e2e-audit-d'"; }
chk_def_audit() { last=$(audit_left_d); [ "$last" = new10 ]; }
check 'audit retention still ran in the deferred run: rows past retention.audit_log deleted, the newer one kept' chk_def_audit
chk_streak() { [ "$(sql "SELECT coalesce(max(deferred_streak), 0) FROM tt.retention_runs")" -ge 4 ]; }
check 'persistent deferral is counted (streak of 4 or more runs)' poll 60 chk_streak
chk_def_warn() { last=$(docker logs "$worker_id" 2>&1 | grep 'retention run did not finish'); has deferred; }
check 'the worker logs a warning once the deferral persists' poll 30 chk_def_warn
sql 'UPDATE tt.grouping_state SET extract_version = 1' >/dev/null
run_once || fail 'a retention run finished ok after the deferral cleared'
chk_def_clear() { gone r_def && [ "$(sql "SELECT deferred_streak FROM tt.retention_runs ORDER BY id DESC LIMIT 1")" = 0 ]; }
check 'the deferred item is deleted once its result is current, and the streak is back to 0' chk_def_clear

# ── Timing: 10,000 items in the window ────────────────────────────────────

echo "scenario: 10,000 items"
reset_data
cfg_keep=true cfg_items=1y; apply_config
wsql "BEGIN;
  INSERT INTO tt.cves (cve_id) SELECT 'CVE-2032-' || lpad(g::text, 5, '0') FROM generate_series(1, 500) g;
  INSERT INTO tt.actors (canonical_name, kind) SELECT 'BULK-ACTOR-' || g, 'group' FROM generate_series(1, 50) g;
  INSERT INTO tt.items (source_id, canonical_url, url_hash, content_hash, title, title_norm, published_at, fetched_at, extracted_version)
    SELECT 'fx-bulk-' || (g % 7), 'http://fx/bulk' || g, sha256(convert_to('u' || g, 'UTF8')), sha256(convert_to('c' || g, 'UTF8')),
           'bulk advisory ' || md5(g::text) || md5((g * 7)::text), lower('bulk advisory ' || md5(g::text) || md5((g * 7)::text)),
           now() - (g * interval '15 seconds'), now() - (g * interval '15 seconds'), 1
      FROM generate_series(1, 10000) g;
  INSERT INTO tt.item_cves (item_id, item_fetched_at, cve_id)
    SELECT i.id, i.fetched_at, c.id FROM tt.items i JOIN tt.cves c ON c.cve_id = 'CVE-2032-' || lpad(((substring(i.canonical_url from 'bulk([0-9]+)')::int % 500) + 1)::text, 5, '0')
     WHERE substring(i.canonical_url from 'bulk([0-9]+)')::int % 3 = 0;
  INSERT INTO tt.item_actors (item_id, item_fetched_at, actor_id)
    SELECT i.id, i.fetched_at, a.id FROM tt.items i JOIN tt.actors a ON a.canonical_name = 'BULK-ACTOR-' || ((substring(i.canonical_url from 'bulk([0-9]+)')::int % 50) + 1)
     WHERE substring(i.canonical_url from 'bulk([0-9]+)')::int % 5 = 0;
  COMMIT;" >/dev/null
if poll 600 settled "$params_default"; then pass 'the worker clustered and checked all 10,000 stored items (the backfill)'; else fail 'the worker clustered and checked all 10,000 stored items (the backfill)'; fi
chk_bulk_count() { last=$(sql "SELECT count(*) FROM tt.items WHERE cluster_key IS NOT NULL"); [ "$last" = 10000 ]; }
check 'every one of the 10,000 items has a cluster key' chk_bulk_count
timing() { # MODE: the slowest of 5 requests, in ms; the answer must hold groups
  local worst=0 ms
  for _ in 1 2 3 4 5; do
    ms=$(curl -sk --noproxy '*' --max-time 20 -o "$scratch/api.out" -w '%{http_code} %{time_total}' -H "Cookie: __Host-tt_session=$session" "$base_url/api/items?since=72h&mode=$1&limit=200" | python3 -c 'import sys; c, t = sys.stdin.read().split(); print(int(float(t) * 1000) if c == "200" else 99999)')
    [ "$ms" -gt "$worst" ] && worst=$ms
  done
  last="mode $1: slowest of 5 = ${worst} ms"
  printf '%s\n' "$last"
  [ "$worst" -lt 1000 ] && python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if len(d["groups"]) > 10 and not d["truncated"] else 1)' "$scratch/api.out"
}
check 'cve+title over 10,000 items answers in under a second (slowest of 5, printed)' timing 'cve%2Btitle'
check 'actor over 10,000 items answers in under a second (slowest of 5, printed)' timing actor
check 'none over 10,000 items answers in under a second (slowest of 5, printed)' timing none

# ── Two workers, one engine ───────────────────────────────────────────────
# The grouping engine exists once per database: it holds a Postgres session
# advisory lock (key 7403003) on a connection of its own. A second worker process
# against the same database starts, finds the lock taken and does no grouping
# work (it logs that it idles); when the first worker stops, the second takes
# over. The second worker is a container of this run's image with the same
# database role, config and sealing key, started beside the compose worker.

if [[ $(tar --version 2>&1) == *'GNU tar'* ]]; then
  tar_owner() { tar --owner="$1" --group="$1" --numeric-owner -cf - -- "${@:2}"; }
else
  tar_owner() { COPYFILE_DISABLE=1 tar --uid "$1" --gid "$1" --uname '' --gname '' --no-xattrs -cf - -- "${@:2}"; }
fi
# start_w2 IMAGE FAULTS: the second worker; its two secret files come from the
# run's own file store (the compose worker has already consumed its copies).
start_w2() {
  local stage="$scratch/w2" f
  rm -rf "$stage"
  mkdir -p "$stage/run/secrets"
  for f in db_tt_worker_password worker_x25519.key; do
    [ -f "$TT_SECRETS_STORE/$f" ] || { last="secret file $f missing from the store"; return 1; }
    cp "$TT_SECRETS_STORE/$f" "$stage/run/secrets/$f" || return 1
  done
  chmod 0400 "$stage"/run/secrets/*
  docker create --name "$w2" --network "${project}_backend" --user 65532:65532 --cap-drop ALL --security-opt no-new-privileges:true \
    -v "$TT_CONFIG_DIR:/config:ro" -e TT_CONFIG=/config/threattracker.yaml \
    -e TT_DB_HOST=postgres -e TT_DB_PORT=5432 -e TT_DB_NAME=threattracker -e TT_DB_USER=tt_worker \
    -e TT_DB_PASSWORD_FILE=/run/secrets/db_tt_worker_password -e TT_SEALING_KEY_FILE=/run/secrets/worker_x25519.key \
    -e "TT_E2E_TIME_SCALE=$scale" -e "TT_E2E_BREAK=$2" "$1" worker >/dev/null 2>&1 || return 1
  (cd "$stage" && tar_owner 65532 run) | docker cp - "$w2:/" >/dev/null 2>&1 || return 1
  docker start "$w2" >/dev/null 2>&1
}
# stop_w2: stop the second worker gracefully (it releases the engine lock), remove
# it, and wait until no session holds the engine lock. A force-removed container
# can leave its Postgres session (and the lock) behind until TCP keepalive gives
# up, which would make the next worker idle; such a stale holder is terminated.
stop_w2() {
  docker stop -t 20 "$w2" >/dev/null 2>&1 || true
  docker rm -f "$w2" >/dev/null 2>&1 || true
  poll 30 engine_free \
    || sql "SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype='advisory' AND classid=0 AND objid=7403003 AND granted" >/dev/null
}
# log_has CONTAINER TEXT: the container's log (through redact) contains TEXT.
log_has() { local out; out=$(docker logs "$1" 2>&1 | redact); case $out in *"$2"*) return 0 ;; esac; return 1; }
clustered_tk1() { [ "$(sql "SELECT count(*) FROM tt.items WHERE canonical_url='http://fx/tk1' AND cluster_key IS NOT NULL AND grouping_epoch > 0")" = 1 ]; }
engine_holders() { sql "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND classid=0 AND objid=7403003 AND granted"; }
engine_free() { [ "$(engine_holders)" = 0 ]; }

echo "scenario: two workers, one engine"
cfg_keep=true cfg_items=1y cfg_kw=ransomware; apply_config
reset_data
w2_ok=0
if start_w2 "$project:local" ''; then
  w2_ok=1
  poll 90 log_has "$w2" 'grouping and retention starting' || w2_ok=0
else
  fail 'start the second worker'
  [ -n "$last" ] && printf '     %s\n' "$last"
fi
if [ "$w2_ok" = 1 ]; then
  pass 'a second worker process started against the same database'
  chk_one_engine() {
    poll 60 log_has "$w2" 'grouping engine idle' || { last='the second worker never logged that it idles'; return 1; }
    last="holders $(engine_holders); second worker active: $(log_has "$w2" 'grouping engine active' && echo yes || echo no); first worker active: $(log_has "$worker_id" 'grouping engine active' && echo yes || echo no)"
    [ "$(engine_holders)" = 1 ] && ! log_has "$w2" 'grouping engine active' && log_has "$worker_id" 'grouping engine active'
  }
  check 'with two workers, exactly one session holds the engine lock: the first runs the engine, the second idles and never becomes active' chk_one_engine
  # Stop the first worker: the lock goes with its connection and the second takes over.
  docker stop "$worker_id" >/dev/null 2>&1
  chk_takeover() {
    poll 60 log_has "$w2" 'grouping engine active' || { last='the second worker never took over'; return 1; }
    mk_item tk1 fx-a 0 'takeover probe item about grouping engines'
    poll 90 clustered_tk1 || { last='the new item was not clustered'; return 1; }
    last="holders $(engine_holders)"
    [ "$(engine_holders)" = 1 ]
  }
  check 'when the first worker stops, the second takes over the engine lock and groups a new item' chk_takeover
else
  fail 'the second worker started and logged its start'
  docker logs --tail 20 "$w2" 2>&1 | redact
fi
stop_w2

# ── Negative runs: the same checks against deliberately broken builds ─────

# swap_break FAULTS: restart web and the worker on the broken image with FAULTS
# switched on (comma-separated), and unlock them again.
swap_break() {
  export TT_SRC_IMAGE="$project-broken:local" TT_E2E_BREAK="$1"
  if ! { "${compose[@]}" up -d --no-deps --force-recreate web worker && "$repo_root/scripts/unlock.sh"; } >"$scratch/swap.log" 2>&1; then
    fail "start the broken build ($1)"; redact <"$scratch/swap.log" | tail -n 20; return 1
  fi
  worker_id=$(cid worker)
  web_id=$(cid web)
  if ! poll 60 bash -c 'docker logs "$0" 2>&1 | grep -q "grouping and retention starting"' "$worker_id"; then
    fail "the broken build ($1) did not start within 60 s"; return 1
  fi
  # The broken worker must actually run the engine (not idle behind another
  # session's lock), or a negative proof would test the wrong build.
  if ! poll 90 bash -c 'docker logs "$0" 2>&1 | grep -q "grouping engine active"' "$worker_id"; then
    fail "the broken build ($1) never became the active grouping engine"; return 1
  fi
  if ! poll 60 bash -c "curl -sk --noproxy '*' --max-time 5 -o /dev/null -w '%{http_code}' -H 'Cookie: __Host-tt_session=$session' '$base_url/api/session' | grep -q 200"; then
    fail "the broken build ($1): web did not answer within 60 s"; return 1
  fi
}

echo "negative: building the broken image"
if docker build -q --build-arg GO_TAGS="e2e brokengrp brokenext" -t "$project-broken:local" "$repo_root" >"$scratch/nb.log" 2>&1; then pass 'build the deliberately broken image'; else fail 'build the deliberately broken image'; redact <"$scratch/nb.log" | tail -n 20; exit 1; fi

# Each leak_* function succeeds only when the broken build left positive
# evidence of the forbidden thing, in data the suite knows it created.
leak_window() { groups_of '/api/items?since=7d' && has 't1,t2,t3'; }
leak_sim() { groups_of '/api/items?since=7d' && has 't1,t2'; }
leak_hidden() { groups_of '/api/items?since=7d&mode=none' && has 'h1'; }
leak_mode() { groups_of '/api/items?since=7d&mode=none' && has ','; }

cfg_keep=true cfg_items=7d cfg_audit=60d cfg_mode='cve+title' cfg_sim=0.6 cfg_window=72h; apply_config
if swap_break window-ignored,sim-ignored,api-hidden,api-mode; then
  seed_grouping
  poll 90 settled "$params_default" || true
  expect_leak 'with the window ignored, the title-similar item 5 days earlier joins the cluster' leak_window
  cfg_sim=0.95; apply_config
  poll 90 settled 'sim=0.9500;window=259200s' || true
  expect_leak 'with title_similarity ignored (0.95 in the file), items of similarity 0.84 still group' leak_sim
  cfg_sim=0.6; apply_config
  expect_leak "with the hidden marks ignored, the user's hidden item is listed" leak_hidden
  expect_leak 'with ?mode= ignored, mode=none still returns the default mode grouping' leak_mode
else
  neg_ran=$((neg_ran + 4))
fi

cfg_keep=true cfg_items=7d cfg_audit=60d; apply_config
leak_retention_audit() { [ "$(sql "SELECT count(*) FROM tt.audit_log WHERE action='e2e-audit' AND target IN ('old100','old70')")" = 2 ]; }
if swap_break ret-ignore-watch,audit-keep; then
  reset_data
  seed_retention
  runs_before=$(runs_n)
  poll 150 wait_run "$runs_before" || fail 'a retention run finished ok on the broken build'
  # With the watchlist ignored the keyword and vendor hits are deleted although
  # keep_watchlist_hits is true: the broken build is detected by their absence.
  leak_ret_watch() { gone r_kw && gone r_vendor && exists r_ioc; }
  expect_leak 'with watchlist hits ignored by retention, keep_watchlist_hits: true still deletes the keyword and vendor hits' leak_ret_watch
  expect_leak 'with the audit retention switched off, audit rows past retention.audit_log remain' leak_retention_audit
else
  neg_ran=$((neg_ran + 2))
fi
# (a) late extraction, (e) audit retention while items are deferred.
if swap_break keep-watch-epoch,ret-defer-skips-audit; then
  # (a) the extractor does not reset the watchlist result, so an item whose
  # evaluation preceded its CVE link stays "current" with no hit.
  reset_data
  late_case >/dev/null
  late_extracted() { [ "$(sql "SELECT extracted_version FROM tt.items WHERE canonical_url='http://fx/r_late'")" = 1 ]; }
  leak_late() { poll 60 late_extracted && [ "$(hits_of r_late vendor:Fortinet)" = 0 ] && run_once && gone r_late; }
  expect_leak 'with the extractor not resetting the watchlist result, the late-extracted item is never checked again and retention deletes it' leak_late
  # (e) the old behaviour: a run with deferred items skips audit retention.
  seed_deferral
  n_before=$(runs_n)
  poll 150 deferred_run "$n_before" || fail 'a deferred retention run was recorded on the broken build'
  leak_defer_audit() { last=$(audit_left_d); has old100 && has old70; }
  expect_leak 'with audit retention skipped on deferral, audit rows past retention.audit_log remain while items are deferred' leak_defer_audit
  sql 'UPDATE tt.grouping_state SET extract_version = 1' >/dev/null
else
  neg_ran=$((neg_ran + 2))
fi

# A watchlist state that is replaced while the engine evaluates. The suite pauses
# the engine at named points (hooks of the brokengrp build; its logic is the real
# one unless a fault is switched on) and plays the other writer itself: a state
# row with a new epoch and another watchlist hash. "sync" is after the engine
# published its configuration, "pass-end" after the whole turn.
hold_on() { # KEY: a detached session that holds the advisory lock KEY
  docker exec -d --user postgres "$postgres_id" psql -X -q -w -U postgres -d threattracker -c "SET application_name = 'e2e-hold-$1'; SELECT pg_advisory_lock($1); SELECT pg_sleep(300)" >/dev/null 2>&1
  poll 15 held "$1"
}
held() { [ "$(sql "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND objid=$1 AND granted")" = 1 ]; }
hold_off() { sql "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = 'e2e-hold-$1'" >/dev/null; }
waiting() { [ "$(sql "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND objid=$1 AND NOT granted")" -ge 1 ]; }
newer_state="UPDATE tt.grouping_state SET watch_epoch = watch_epoch + 1, watch_hash = 'e2e-other-config'"
stale_start() {
  cfg_keep=true cfg_items=7d cfg_audit=60d cfg_kw=ransomware; apply_config
  reset_data
  mk_item p1 fx-a 1 'a probe item about nothing special'
  poll 60 settled "$params_default" || return 1
  sql "INSERT INTO tt.item_watch (item_id, item_fetched_at, reason) SELECT id, fetched_at, 'keyword:newer' FROM tt.items WHERE canonical_url='http://fx/p1'" >/dev/null
}
stale_cleanup() {
  hold_off 7403991; hold_off 7403992
  cfg_kw='ransomware, probe'; apply_config
}
state_of() { sql 'SELECT watch_epoch || $$ $$ || watch_hash FROM tt.grouping_state'; }

# An evaluation whose watchlist state was replaced cannot write hits.
stale_scenario() {
  stale_start || { last='the probe item did not settle'; return 1; }
  # The sync lock first and the end-of-turn lock only once the engine waits at the
  # sync point: taken the other way round, an engine already inside a turn would
  # stop at its end and never reach the sync point.
  hold_on 7403991 || { last='could not hold the sync lock'; return 1; }
  poll 30 waiting 7403991 || { last='the engine never reached the sync point'; return 1; } # the engine published its configuration (epoch e, hash h) and is paused
  hold_on 7403992 || { last='could not hold the pass-end lock'; return 1; }
  sql "UPDATE tt.items SET watch_epoch = 0" >/dev/null # the item is pending for that epoch
  sql "$newer_state" >/dev/null # a newer configuration replaced it; it also wrote a hit for the item
  hold_off 7403991
  poll 30 waiting 7403992 || { last='the engine never reached the end of its turn'; return 1; } # the turn finished
  sc_item_epoch=$(sql "SELECT watch_epoch FROM tt.items WHERE canonical_url='http://fx/p1'")
  last="state $(state_of), item epoch $sc_item_epoch, newer hit $(hits_of p1 keyword:newer)"
}
if swap_break pause-sync,pause-pass-end; then
  chk_stale_fixed() { stale_scenario && [ "$sc_item_epoch" = 0 ] && [ "$(hits_of p1 keyword:newer)" = 1 ]; }
  check 'an evaluation whose watchlist state was replaced writes nothing: the other hit stays and the item is not stamped (brokengrp image, pause hooks only)' chk_stale_fixed
  stale_cleanup
  chk_stale_hit() { [ "$(hits_of p1 keyword:probe)" = 1 ]; }
  check 'once the newer state is gone the worker carries on: the current watchlist checks the item and it gets its keyword hit' poll 60 chk_stale_hit
fi
if swap_break pause-sync,pause-pass-end,watch-hash-unbound; then
  leak_stale() { stale_scenario && [ "$sc_item_epoch" != 0 ] && [ "$(hits_of p1 keyword:newer)" = 0 ]; }
  expect_leak 'with the epoch not bound to the watchlist hash, the stale evaluation deletes the other hit and stamps the item' leak_stale
  stale_cleanup
else
  neg_ran=$((neg_ran + 1))
fi

# A former lock holder cannot publish. The engine captures its configuration
# (keep_watchlist_hits false here) and is paused just before it would publish it
# ("pre-sync"); its lock connection is then killed while the process and its
# pooled connections live on; the suite takes the lock itself and publishes a
# newer state (protection on, another watchlist); the engine is released. The
# engine's publication must change nothing and it must delete nothing. The fault
# "sync-via-pool" publishes through the pool again, without the lock condition.
lock_pid() { sql "SELECT pid FROM pg_locks WHERE locktype='advisory' AND classid=0 AND objid=7403003 AND granted"; }
state_snap() { sql "SELECT grouping_epoch || '|' || watch_epoch || '|' || watch_hash || '|' || keep_watchlist_hits FROM tt.grouping_state"; }
lockloss_cleanup() {
  hold_off 7403993; hold_off 7403003
  cfg_keep=true cfg_kw='ransomware, probe'; apply_config
}
lock_free() { [ "$(engine_holders)" = 0 ]; }
lock_retaken() { [ "$(engine_holders)" = 1 ]; }
lockloss_moved() { [ "$(state_snap)" != "$ll_before" ] || log_has "$worker_id" 'lost the engine lock'; }
lockloss_scenario() {
  cfg_keep=false cfg_items=7d cfg_audit=60d cfg_kw=ransomware; apply_config
  reset_data
  poll 60 keep_is f || { last='the engine did not publish keep_watchlist_hits=false'; return 1; }
  hold_on 7403993 || { last='could not hold the pre-sync lock'; return 1; }
  poll 60 waiting 7403993 || { last='the engine never reached the pre-sync point'; return 1; } # it has captured keep=false and is paused
  mk_item lk1 fx-a 960 'ransomware leak notice' # 40 days old, past retention.items
  sql "INSERT INTO tt.item_watch (item_id, item_fetched_at, reason) SELECT id, fetched_at, 'keyword:ransomware' FROM tt.items WHERE canonical_url='http://fx/lk1'" >/dev/null
  ll_pid=$(lock_pid)
  [ -n "$ll_pid" ] || { last='no session holds the engine lock'; return 1; }
  sql "SELECT pg_terminate_backend($ll_pid)" >/dev/null # the lock connection dies, the process does not
  poll 15 lock_free || { last='the engine lock was not released'; return 1; }
  hold_on 7403003 || { last='could not take the engine lock as the other holder'; return 1; }
  sql "UPDATE tt.grouping_state SET keep_watchlist_hits = true, watch_hash = 'e2e-other-config', watch_epoch = watch_epoch + 1" >/dev/null
  ll_before=$(state_snap)
  hold_off 7403993 # the engine goes on to publish what it captured
  poll 30 lockloss_moved || true
  ll_after=$(state_snap)
  last="before $ll_before, after $ll_after, item $(exists lk1 && echo kept || echo deleted)"
}
if swap_break pause-pre-sync; then
  chk_lockloss() {
    lockloss_scenario || return 1
    [ "$ll_after" = "$ll_before" ] && exists lk1 && log_has "$worker_id" 'lost the engine lock' || return 1
    # And it idles while the other holder has the lock, then takes it again.
    poll 30 log_has "$worker_id" 'grouping engine idle' || { last='the engine did not idle'; return 1; }
    hold_off 7403003
    poll 60 lock_retaken
  }
  check 'an engine whose lock connection died while its process lives publishes nothing (hash, flag and epochs unchanged), deletes nothing, idles while another session holds the lock and takes it again afterwards (brokengrp image, pre-sync hook only)' chk_lockloss
  lockloss_cleanup
fi
if swap_break pause-pre-sync,sync-via-pool; then
  leak_lockloss() { lockloss_scenario; [ "$ll_after" != "$ll_before" ] && [ "${ll_after##*|}" = false ]; }
  expect_leak 'with publication through the pool instead of the lock connection, the former holder overwrites the newer state: keep_watchlist_hits is false again' leak_lockloss
  lockloss_cleanup
else
  neg_ran=$((neg_ran + 1))
fi

# Two engines: without the lock both workers run the engine.
if swap_break engine-no-lock; then
  if start_w2 "$project-broken:local" engine-no-lock && poll 90 log_has "$w2" 'grouping engine active'; then
    leak_two_engines() { last="holders $(engine_holders)"; log_has "$worker_id" 'grouping engine active' && log_has "$w2" 'grouping engine active' && [ "$(engine_holders)" = 0 ]; }
    expect_leak 'with the engine lock removed, both workers run the engine at the same time (no session holds the lock)' leak_two_engines
  else
    fail 'start the second worker on the broken build'
    neg_ran=$((neg_ran + 1))
  fi
  stop_w2
else
  neg_ran=$((neg_ran + 1))
fi

# (isolation) the SQL function without its isolation check: the same case then
# deletes an item whose ioc_hits row was committed after the snapshot. The
# variant is the function's own definition with the test made always false.
cfg_items=1y; apply_config
iso_fn_orig=$(sql "SELECT pg_get_functiondef('tt.retention_delete_items(interval,boolean,integer)'::regprocedure)")
iso_marker="<> 'read committed'"
iso_fn_broken=${iso_fn_orig/"$iso_marker"/"<> current_setting('transaction_isolation')"}
if [ "$iso_fn_broken" != "$iso_fn_orig" ] && [ -z "$(sql "$iso_fn_broken")" ]; then
  # A serialization error ("could not serialize access") means the running engine
  # touched the item after the snapshot: that outcome is inconclusive (neither the
  # leak nor protection), so the case is seeded and tried again, up to 3 times.
  # It is never counted as the leak.
  leak_iso() {
    local attempt
    for attempt in 1 2 3; do
      iso_case 'REPEATABLE READ'
      has 'could not serialize' || break
      [ "$attempt" = 3 ] && return 1
    done
    has 'deleted=1' && gone r_iso && [ "$(sql "SELECT count(*) FROM tt.ioc_hits")" = 1 ]
  }
  expect_leak 'with the isolation check missing, REPEATABLE READ deletes an item whose ioc_hits row was committed after its snapshot' leak_iso
  sql "$iso_fn_orig" >/dev/null
else
  fail 'install the function without its isolation check for the negative proof'
  neg_ran=$((neg_ran + 1))
fi

# (b, protection from the database) the function with the caller's flag in force
# again, as the previous round had it: the same direct call, passing false while
# true is published, then deletes the watch-hit item. The variant is the
# function's own definition with one line added.
cfg_keep=true cfg_items=1y cfg_kw=ransomware; apply_config
poll 60 keep_is t || fail 'the protection setting is published as true (negative proof)'
keepfn_orig=$(sql "SELECT pg_get_functiondef('tt.retention_delete_items(interval,boolean,integer)'::regprocedure)")
keepfn_marker='LOCK TABLE tt.ioc_hits IN SHARE MODE;'
keepfn_broken=${keepfn_orig/"$keepfn_marker"/"keep := keep_watchlist_hits; $keepfn_marker"}
if [ "$keepfn_broken" != "$keepfn_orig" ] && [ -z "$(sql "$keepfn_broken")" ]; then
  leak_keepdb() { seed_keepdb; keepdb_case false; has 'deleted=1 exists=0'; }
  expect_leak 'with the function using its caller'"'"'s flag, a call passing false deletes the watch-hit item although true is published' leak_keepdb
  sql "$keepfn_orig" >/dev/null
else
  fail 'install the function that uses its caller'"'"'s flag for the negative proof'
  neg_ran=$((neg_ran + 1))
fi

# (b) and (d) are properties of the SQL function itself, so the broken variant is
# the previous round's function installed in its place (no freshness test, no
# NULL check), and the same cases run against it.
legacy_sql=$(cat <<'SQL'
CREATE OR REPLACE FUNCTION tt.retention_delete_items(older_than interval, keep_watchlist_hits boolean DEFAULT true, max_rows integer DEFAULT 20000)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = tt, pg_temp AS $f$
DECLARE deleted bigint;
BEGIN
  DELETE FROM items i USING (SELECT t.id, t.fetched_at FROM items t
      WHERE t.fetched_at < now() - older_than
        AND NOT EXISTS (SELECT 1 FROM ioc_hits h WHERE h.item_id = t.id)
        AND (NOT keep_watchlist_hits OR NOT EXISTS (SELECT 1 FROM item_watch w WHERE w.item_id = t.id))
      ORDER BY t.fetched_at, t.id LIMIT max_rows) d
   WHERE i.id = d.id AND i.fetched_at = d.fetched_at;
  GET DIAGNOSTICS deleted = ROW_COUNT;
  RETURN deleted;
END $f$
SQL
)
if [ -z "$(sql "$legacy_sql")" ]; then
  cfg_kw=ransomware cfg_items=1y; apply_config
  seed_reset || true
  leak_reset() { reset_case; has 'exists=0'; }
  expect_leak 'with the freshness test missing from the SQL function, the item whose epoch a CVE change reset is deleted by a direct call' leak_reset
  leak_null() { last=$(rsql tt_worker "SELECT tt.retention_delete_items('7 days', true, NULL)" 2>&1); ! has 'must not be NULL' && ! has 'ERROR'; }
  expect_leak 'with the NULL check missing, max_rows NULL is accepted (no row cap)' leak_null
else
  fail 'install the previous round function for the negative proofs'
  neg_ran=$((neg_ran + 2))
fi
unset TT_SRC_IMAGE TT_E2E_BREAK

# A negative proof that was skipped (its broken build did not start) is not a
# pass: a full run must execute exactly the number of proofs it was written with.
printf 'negative proofs executed: %s (expected %s)\n' "$neg_ran" "$neg_expected"
if [ "$neg_ran" -eq "$neg_expected" ]; then pass "every negative proof ran ($neg_ran of $neg_expected)"; else fail "negative proofs executed: $neg_ran, expected $neg_expected"; fi

[ "$failed" -eq 0 ]
