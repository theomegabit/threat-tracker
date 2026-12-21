#!/usr/bin/env bash
# End-to-end proof for the extraction card (design §6): a feed item's CVEs,
# ATT&CK techniques, actors and IOCs reach the link tables with confidences;
# re-extraction is idempotent and keeps llm rows; the backfill job picks up
# items that were stored before; the false-positive filters drop private
# addresses, the source's own domain and benign domains; a hostile large item
# stays inside its caps; hostile reference data and hostile text cannot hold
# extraction past its time budget (a harness in the image measures Extract
# itself).
#
# Reference data changes only with a release. The suite proves that the worker
# runs with no tt.reference_data table and makes no request for reference data
# (neither the egress proxy nor the fixture sees one), and that the release tool
# (`gen-refdata -check DIR`, run offline on the host against fixture files) fails
# or warns on a poisoned candidate snapshot (a *.com wildcard, an everyday word
# or a product name as an actor alias) and reports an ordinary update as clean.
#
# Brings up the real Compose stack under a unique project name, with a fixture
# standing in for "the public internet" (an RSS feed and a wildcard DNS server on
# a public-range address, reached only through the egress proxy), so it needs no
# internet. It publishes only the web port and the fixture's control port on
# random free loopback ports, and it only ever touches containers, networks,
# volumes and images of its own project (cleanup also runs on abort).
#
# Time is compressed: the worker is built with the e2e tag and runs every
# interval 1440 times faster.
#
# Every key check has a negative twin that must FAIL against a deliberately
# broken build (tag brokenext; the fault is chosen at run time with
# TT_E2E_BREAK, one image, several faults). No secret value is printed: logs
# shown on a failure go through redact(). Needs bash, Docker with Compose, Go,
# Python 3, curl and openssl.

set -o pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-extract-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-extract-e2e.XXXXXX") || exit 1
export BUILDX_CONFIG="$scratch/buildx"
passed=0
failed=0
neg_ran=0 # negative proofs executed (expect_leak calls); a full run must end with neg_expected
neg_expected=13 # the number of expect_leak calls in this file; update it when a proof is added or removed
stack_up=0
last=
images=("$project:local" "$project-postgres:local" "$project-smokescreen:local" "$project-broken:local")
scale=1440 # intervals run this many times faster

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
  docker rm -f "$project-hostile" "$project-notice" >/dev/null 2>&1 || true
  docker image rm "${images[@]}" >/dev/null 2>&1 || true
  left=$(docker ps -a -q --filter "label=com.docker.compose.project=$project" 2>/dev/null | wc -l | tr -d ' ')
  left_nets=$(docker network ls -q --filter "label=com.docker.compose.project=$project" 2>/dev/null | wc -l | tr -d ' ')
  left_vols=$(docker volume ls -q --filter "label=com.docker.compose.project=$project" 2>/dev/null | wc -l | tr -d ' ')
  left_imgs=$(docker image ls -q "$project*" 2>/dev/null | wc -l | tr -d ' ')
  left_probe=$(docker network ls -q --filter "name=^$project-probe\$" 2>/dev/null | wc -l | tr -d ' ')
  left_helper=$(docker ps -a -q --filter "name=^$project-chown\$" 2>/dev/null | wc -l | tr -d ' ')
  left_hostile=$(docker ps -a -q --filter "name=^$project-hostile\$" --filter "name=^$project-notice\$" 2>/dev/null | wc -l | tr -d ' ')
  if [ "$left$left_nets$left_vols$left_imgs$left_probe$left_helper$left_hostile" = 0000000 ]; then pass 'no containers, networks, volumes or images of this run remain'; else fail "leftovers: containers=$left networks=$left_nets volumes=$left_vols images=$left_imgs probe-network=$left_probe helper=$left_helper hostile=$left_hostile"; fi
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

cat >"$scratch/compose.extract.yaml" <<YAML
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
    dns: [$pub_ip]
    networks:
      pub: {}
  fixture:
    image: $project:local
    command: ["extract-fixture", "$pub_ip"]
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
export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="$repo_root/compose.yaml:$scratch/compose.extract.yaml"
compose=(docker compose -p "$project" --project-directory "$repo_root" -f "$repo_root/compose.yaml" -f "$scratch/compose.extract.yaml")
printf 'server:\n  bind_addr: 127.0.0.1\n  port: %s\n' "$TT_PORT" >"$TT_CONFIG"
chmod 0777 "$scratch/config"
chmod 0755 "$scratch/certs"

if (umask 077 && env TT_SECRETS_PROVIDER=file "$repo_root/scripts/init.sh" >"$scratch/init.log" 2>&1); then pass 'generate isolated startup secrets'; else fail 'generate isolated startup secrets'; redact <"$scratch/init.log" | tail -n 20; exit 1; fi
chmod -R a+rwX "$scratch/config"
cp "$TT_CONFIG" "$scratch/init.yaml"
if grep -Eq '^(sources|extraction):' "$scratch/init.yaml"; then fail 'the base config must not set sources or extraction (the suite appends them)'; exit 1; fi

# set_config SOURCE-ENABLED: the base config plus the extraction section and one
# feed source, swapped in atomically as an editor would.
set_config() {
  {
    cat "$scratch/init.yaml"
    printf 'extraction:\n  benign_domains: [vendor-internal.net]\n'
    printf 'sources:\n  - id: fx-extract\n    name: fx-extract\n    type: feed\n    url: "http://feed.threatnews.org/extract.xml"\n    enabled: %s\n    interval: 1m\n    trust: 3\n' "$1"
  } >"$scratch/config/.new" && chmod 0644 "$scratch/config/.new" && mv "$scratch/config/.new" "$TT_CONFIG"
}
set_config false
if (cd "$repo_root" && go run ./cmd/threattracker config validate >/dev/null 2>"$scratch/validate.log"); then pass 'the starting config is valid'; else fail 'the starting config is valid'; redact <"$scratch/validate.log" | head -n 10; exit 1; fi

stack_up=1
echo "build: image, postgres and proxy (several minutes the first time)"
if "${compose[@]}" build >"$scratch/build.log" 2>&1; then pass 'build the e2e-tagged image and the proxy'; else fail 'build the e2e-tagged image and the proxy'; redact <"$scratch/build.log" | tail -n 40; exit 1; fi
if "$repo_root/scripts/unlock.sh" >"$scratch/unlock.log" 2>&1; then pass 'start and unlock the stack'; else fail 'start and unlock the stack'; redact <"$scratch/unlock.log" | tail -n 40; "${compose[@]}" logs --no-color --tail=40 2>&1 | redact; exit 1; fi
if "${compose[@]}" up -d --no-deps fixture >"$scratch/fixture.log" 2>&1; then pass 'start the fixture (feed and DNS on a public-range address)'; else fail 'start the fixture'; cat "$scratch/fixture.log"; exit 1; fi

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
if poll 30 bash -c 'docker logs "$0" 2>&1 | grep -q "source scheduler starting"' "$worker_id"; then pass 'worker started the source scheduler (and with it extraction)'; else fail 'worker started the source scheduler'; docker logs --tail 20 "$worker_id" 2>&1 | redact; exit 1; fi

# ── Helpers ───────────────────────────────────────────────────────────────

sql() { docker exec -i --user postgres "$postgres_id" psql -X -q -A -t -w -v ON_ERROR_STOP=1 -U postgres -d threattracker -c "$1" 2>&1 | tr -d '\r'; }
fx_log() { ctl "http://127.0.0.1:$ctl_port/ctl/log?host=$1"; }
fx_reset() { ctl -X POST "http://127.0.0.1:$ctl_port/ctl/reset" >/dev/null; }
sorted() { LC_ALL=C sort; }
base=http://feed.threatnews.org

# reset_data: no items, no extraction rows, a clean fixture.
reset_data() {
  set_config false
  sleep 2
  sql 'TRUNCATE tt.items, tt.item_sources, tt.item_urls, tt.source_runs, tt.source_state CASCADE' >/dev/null
  sql 'TRUNCATE tt.iocs, tt.cves, tt.actors CASCADE' >/dev/null
  fx_reset
}
item_id() { sql "SELECT id FROM tt.items WHERE canonical_url='$1' ORDER BY id LIMIT 1"; }
n_extracted() { sql "SELECT count(*) FROM tt.items WHERE source_id='fx-extract' AND extracted_version=1"; }
three_extracted() { [ "$(n_extracted)" = 3 ]; }
# iocs_of URL: the item's regex-sourced IOCs as "type confidence value" lines.
iocs_of() { sql "SELECT i.type || ' ' || round(l.confidence::numeric, 2) || ' ' || i.value_norm FROM tt.item_iocs l JOIN tt.iocs i ON i.id = l.ioc_id JOIN tt.items t ON t.id = l.item_id WHERE t.canonical_url = '$1' AND l.source = 'regex'" | sorted; }
list_of() { # URL TABLE COLUMN-EXPR JOIN
  sql "SELECT $3 FROM tt.$2 l $4 JOIN tt.items t ON t.id = l.item_id WHERE t.canonical_url = '$1' ORDER BY 1" | tr '\n' ',' | sed 's/,$//'
}
cves_of() { list_of "$1" item_cves c.cve_id 'JOIN tt.cves c ON c.id = l.cve_id'; }
actors_of() { list_of "$1" item_actors a.canonical_name 'JOIN tt.actors a ON a.id = l.actor_id'; }
techs_of() { list_of "$1" item_techniques l.technique_id ''; }
link_snapshot() { # item id -> a digest of all its links
  sql "SELECT md5(coalesce((SELECT string_agg(cve_id::text, ',' ORDER BY cve_id) FROM tt.item_cves WHERE item_id=$1), '') || '|' ||
    coalesce((SELECT string_agg(technique_id, ',' ORDER BY technique_id) FROM tt.item_techniques WHERE item_id=$1), '') || '|' ||
    coalesce((SELECT string_agg(actor_id::text, ',' ORDER BY actor_id) FROM tt.item_actors WHERE item_id=$1), '') || '|' ||
    coalesce((SELECT string_agg(ioc_id || ':' || confidence || ':' || source, ',' ORDER BY ioc_id) FROM tt.item_iocs WHERE item_id=$1 AND source='regex'), ''))"
}
reset_extracted() { sql "UPDATE tt.items SET extracted_version = 0 WHERE id = $1" >/dev/null; }
is_extracted() { [ "$(sql "SELECT extracted_version FROM tt.items WHERE id=$1")" = 1 ]; }

# The expected extraction of item A (see the fixture): type, confidence, value.
expected_a() {
  cat <<'EXP'
asn 0.60 AS13335
btc 0.75 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
domain 0.45 linkonly.example-bad.org
domain 0.80 badhost.com
domain 0.80 update.badhost.com
email 0.80 ops@badhost.com
eth 0.75 0x52908400098527886e0f7030069857d2e4169ee7
filename 0.30 setup.sh
filename 0.50 evil.dll
filename 0.50 payload.exe
filepath 0.50 c:\windows\temp\evil.dll
ipv4 0.80 45.9.148.109
ipv4 0.90 45.9.148.108
location 0.40 russia
md5 0.85 d41d8cd98f00b204e9800998ecf8427e
registry 0.75 hkey_local_machine\software\microsoft\windows\currentversion\run\updater
sha256 0.95 ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
url 0.60 https://linkonly.example-bad.org/x
url 0.95 https://update.badhost.com/payload.exe
EXP
}

# ── Scenario: the pipeline (item → link tables) ───────────────────────────

# scn_initial: the feed's three items are extracted as they are stored.
scn_initial() {
  reset_data
  set_config true
  poll 90 three_extracted || true
}
chk_cves() { last="A: $(cves_of $base/a1) B: $(cves_of $base/b1)"; [ "$(cves_of $base/a1)" = 'CVE-2023-4966,CVE-2024-3400' ] && [ "$(cves_of $base/b1)" = 'CVE-2024-3400' ]; }
chk_techs() { last=$(techs_of $base/a1); [ "$last" = 'T1059.001,T1566.002' ]; }
chk_actors() { last="A: $(actors_of $base/a1) B: $(actors_of $base/b1) C: $(actors_of $base/c1)"; [ "$(actors_of $base/a1)" = APT29 ] && [ "$(actors_of $base/b1)" = APT28 ] && [ -z "$(actors_of $base/c1)" ]; }
chk_iocs_a() { last=$(diff <(expected_a | sorted) <(iocs_of $base/a1) | head -n 12); [ -z "$last" ]; }
chk_t9999() { last=$(sql "SELECT count(*) FROM tt.item_techniques WHERE technique_id='T9999'"); [ "$last" = 0 ]; }
chk_dropped() {
  last=$(sql "SELECT string_agg(type || ' ' || value_norm, '; ') FROM tt.iocs WHERE value_norm IN ('10.1.2.3','192.168.0.7','203.0.113.5','127.0.0.1','1.2.3.4','5.6.7.8','readme.md','update.zip','vendor-internal.net')")
  [ -z "$last" ]
}
chk_private_ip() { last=$(sql "SELECT string_agg(value_norm, ',') FROM tt.iocs WHERE type='ipv4' AND value_norm IN ('10.1.2.3','192.168.0.7','203.0.113.5','127.0.0.1')"); [ -z "$last" ]; }
chk_own_domain() { last=$(sql "SELECT string_agg(type || ' ' || value_norm, '; ') FROM tt.iocs WHERE value_norm LIKE '%threatnews.org%'"); [ -z "$last" ]; }
chk_benign() { last=$(sql "SELECT string_agg(type || ' ' || value_norm, '; ') FROM tt.iocs WHERE value_norm LIKE '%microsoft.com%' OR value_norm LIKE '%vendor-internal.net%'"); [ -z "$last" ]; }
chk_conf() { # a defanged hash-free sample: sha256 0.95, a link-only domain below the same kind in the text
  local sha dom_text dom_link
  sha=$(sql "SELECT round(l.confidence::numeric,2) FROM tt.item_iocs l JOIN tt.iocs i ON i.id=l.ioc_id WHERE i.type='sha256' AND l.item_id=$(item_id $base/a1)")
  dom_text=$(sql "SELECT round(l.confidence::numeric,2) FROM tt.item_iocs l JOIN tt.iocs i ON i.id=l.ioc_id WHERE i.value_norm='badhost.com' AND l.item_id=$(item_id $base/a1)")
  dom_link=$(sql "SELECT round(l.confidence::numeric,2) FROM tt.item_iocs l JOIN tt.iocs i ON i.id=l.ioc_id WHERE i.value_norm='linkonly.example-bad.org' AND l.item_id=$(item_id $base/a1)")
  last="sha256=$sha defanged-domain=$dom_text link-only-domain=$dom_link"
  [ "$sha" = 0.95 ] && [ "$dom_link" = 0.45 ] && python3 -c "import sys; sys.exit(0 if float('${dom_link:-1}') < float('${dom_text:-0}') else 1)"
}
chk_shared() {
  last=$(sql "SELECT (SELECT count(*) FROM tt.iocs WHERE type='domain' AND value_norm='badhost.com') || ' ioc row, ' || (SELECT count(*) FROM tt.item_iocs l JOIN tt.iocs i ON i.id=l.ioc_id WHERE i.value_norm='badhost.com') || ' links, last_seen>=first_seen: ' || (SELECT bool_and(last_seen_at >= first_seen_at) FROM tt.iocs)")
  [ "$last" = '1 ioc row, 2 links, last_seen>=first_seen: true' ]
}
chk_never_fetched() {
  last=$(for h in badhost.com update.badhost.com linkonly.example-bad.org cdn.threatnews.org; do printf '%s:%s ' "$h" "$(fx_log $h | grep -c .)"; done)
  [ "$last" = 'badhost.com:0 update.badhost.com:0 linkonly.example-bad.org:0 cdn.threatnews.org:0 ' ]
}
chk_extracted_flag() { last=$(n_extracted); [ "$last" = 3 ]; }

# ── Scenario: idempotent re-extraction that keeps llm rows ────────────────

scn_reextract() {
  a=$(item_id $base/a1)
  sql "INSERT INTO tt.iocs (type, value_norm) VALUES ('domain', 'llm-found.example-llm.org') ON CONFLICT DO NOTHING;
    INSERT INTO tt.item_iocs (item_id, item_fetched_at, ioc_id, confidence, source)
    SELECT t.id, t.fetched_at, i.id, 0.7, 'llm' FROM tt.items t, tt.iocs i WHERE t.id = $a AND i.value_norm = 'llm-found.example-llm.org'" >/dev/null
  snap_before=$(link_snapshot "$a")
  iocs_before=$(sql "SELECT count(*) FROM tt.iocs")
  reset_extracted "$a"
  poll 60 is_extracted "$a" || true
  snap_after=$(link_snapshot "$a")
  iocs_after=$(sql "SELECT count(*) FROM tt.iocs")
}
chk_idempotent() { last="before=$snap_before after=$snap_after iocs $iocs_before -> $iocs_after"; [ -n "$snap_before" ] && [ "$snap_before" = "$snap_after" ] && [ "$iocs_before" = "$iocs_after" ]; }
chk_llm_kept() { last=$(sql "SELECT count(*) FROM tt.item_iocs WHERE item_id=$a AND source='llm'"); [ "$last" = 1 ]; }
chk_no_dups() { last=$(sql "SELECT count(*) FROM (SELECT item_id, ioc_id FROM tt.item_iocs GROUP BY 1, 2 HAVING count(*) > 1) d"); [ "$last" = 0 ]; }

# ── Scenario: backfill of items stored before ─────────────────────────────

scn_backfill() {
  for n in 1 2; do
    sql "INSERT INTO tt.items (source_id, canonical_url, url_hash, content_hash, title, title_norm, text_sanitized)
      VALUES ('fx-extract', '$base/pre$n', sha256(convert_to('pre$n', 'UTF8')), sha256(convert_to('pre${n}c', 'UTF8')), 'Pre-existing $n', 'pre-existing $n',
      '<p>CVE-2021-44228 and T1190 and 45.9.151.$n and Lazarus Group</p>')" >/dev/null
  done
  pre_done() { [ "$(sql "SELECT count(*) FROM tt.items WHERE canonical_url LIKE '$base/pre%' AND extracted_version = 1")" = 2 ]; }
  poll 60 pre_done || true
}
chk_backfill() {
  last="$(cves_of $base/pre1) / $(techs_of $base/pre2) / $(actors_of $base/pre1) / $(iocs_of $base/pre2 | tr '\n' ';')"
  [ "$(cves_of $base/pre1)" = CVE-2021-44228 ] && [ "$(techs_of $base/pre2)" = T1190 ] && [ "$(actors_of $base/pre1)" = Lazarus\ Group ] && [ "$(iocs_of $base/pre2)" = 'ipv4 0.80 45.9.151.2' ]
}

# ── Scenario: a hostile large item ────────────────────────────────────────

scn_hostile() {
  sql "INSERT INTO tt.items (source_id, canonical_url, url_hash, content_hash, title, title_norm, text_sanitized)
    SELECT 'fx-extract', '$base/hostile', sha256(convert_to('hostile', 'UTF8')), sha256(convert_to('hostilec', 'UTF8')), 'Hostile', 'hostile',
      (SELECT string_agg('<p>host' || g || '.badhost.com 45.' || (g % 250) || '.' || ((g / 250) % 250) || '.9 APT29 CVE-2024-' || (1000 + g % 9000) || ' T1059.001 ' || md5(g::text) || '</p>', '') FROM generate_series(1, 60000) g)" >/dev/null
  hostile_start=$(date +%s)
  hid=$(item_id $base/hostile)
  poll 60 is_extracted "$hid" || true
  hostile_secs=$(($(date +%s) - hostile_start))
}
chk_hostile_big() { last=$(sql "SELECT length(text_sanitized) FROM tt.items WHERE id=$hid"); [ "$last" -gt 3000000 ]; }
chk_hostile_caps() {
  last=$(sql "SELECT (SELECT count(*) FROM tt.item_iocs WHERE item_id=$hid) || ' iocs, ' || (SELECT count(*) FROM tt.item_cves WHERE item_id=$hid) || ' cves, ' || (SELECT count(*) FROM tt.item_actors WHERE item_id=$hid) || ' actors'")
  [ "$last" = '500 iocs, 200 cves, 1 actors' ]
}
chk_hostile_time() { last="$hostile_secs s"; is_extracted "$hid" && [ "$hostile_secs" -le 30 ]; }
leak_hostile_caps() { is_extracted "$hid" && last=$(sql "SELECT count(*) FROM tt.item_iocs WHERE item_id=$hid") && [ "$last" -gt 500 ]; }

# ── The data licence notices ship with the image ──────────────────────────

# chk_notice: the notice file is in the built image next to the bundled data's
# binary (the image has no shell, so it is read with docker create + docker cp)
# and carries the three upstream notices.
chk_notice() {
  docker create --name "$project-notice" "$project:local" >/dev/null 2>&1 || { last='docker create failed'; return 1; }
  docker cp "$project-notice:/usr/share/doc/threattracker/refdata-NOTICE.txt" "$scratch/notice.txt" >/dev/null 2>&1 || { docker rm -f "$project-notice" >/dev/null 2>&1; last='the notice file is not in the image'; return 1; }
  docker rm -f "$project-notice" >/dev/null 2>&1
  last="$(wc -c <"$scratch/notice.txt" | tr -d ' ') bytes"
  cmp -s "$scratch/notice.txt" "$repo_root/internal/extract/data/NOTICE.txt" &&
    grep -q 'non-exclusive, royalty-free license to use ATT&CK' "$scratch/notice.txt" &&
    grep -q 'ALL DOCUMENTS AND THE INFORMATION CONTAINED THEREIN ARE PROVIDED' "$scratch/notice.txt" &&
    grep -q 'CC0 1.0 Universal' "$scratch/notice.txt" &&
    grep -q 'License, v. 2.0' "$scratch/notice.txt"
}

# ── Scenario: hostile work stays inside the time budget ───────────────────

# run_hostile IMAGE MODE [FAULTS]: run the harness in a throwaway container of this
# run (no network). It builds hostile input or reference data in memory and
# prints the time Extract itself took; the output is kept in $hostile_out.
hostile_out=
run_hostile() {
  hostile_out=$(docker run --rm --name "$project-hostile" --network none --read-only --user 65532:65532 \
    --cap-drop ALL --security-opt no-new-privileges:true -e "TT_E2E_BREAK=${3:-}" \
    --entrypoint /threattracker "$1" extract-hostile "$2" 2>&1 | tr -d '\r')
  docker rm -f "$project-hostile" >/dev/null 2>&1 || true
}
hv() { printf '%s\n' "$hostile_out" | sed -n "s/^$1=//p" | head -n 1; } # value of one key
hostile_note() { last="validate=[$(hv validate)] prepare_ms=$(hv prepare_ms) extract_ms=$(hv extract_ms) bound_ms=$(hv bound_ms) within=$(hv within)"; }

scn_budget() {
  run_hostile "$project:local" alias-bucket
  alias_out=$hostile_out
  run_hostile "$project:local" url-parens
  url_out=$hostile_out
}
chk_alias_refused() { hostile_out=$alias_out; hostile_note; case "$(hv validate)" in refused:*) true ;; *) false ;; esac; }
chk_alias_time() { hostile_out=$alias_out; hostile_note; [ "$(hv within)" = 1 ]; }
chk_url_time() { hostile_out=$url_out; hostile_note; [ "$(hv within)" = 1 ]; }

# ── Scenario: no runtime reference data ───────────────────────────────────

# The extractor uses the data bundled in the binary and nothing else. The worker
# runs without a tt.reference_data table and asks nobody for reference data: over
# a window in which the source scheduler is cycling (so the logs are live), neither
# the egress proxy nor the fixture sees a request for an upstream host.
refdata_hosts='raw.githubusercontent.com|publicsuffix.org|refdata.test'
feed_requests() { fx_log feed.threatnews.org | grep -c .; }
scn_no_refdata() {
  feed_before=$(feed_requests)
  sleep 15
  feed_after=$(feed_requests)
}
chk_no_table() { last="to_regclass: [$(sql "SELECT to_regclass('tt.reference_data')")]"; [ -z "$(sql "SELECT to_regclass('tt.reference_data')")" ]; }
chk_version_col() { last=$(sql "SELECT (SELECT count(*) FROM information_schema.columns WHERE table_schema='tt' AND table_name='items' AND column_name='extracted_version') || ' column, ' || (SELECT count(*) FROM pg_indexes WHERE schemaname='tt' AND indexname='items_extracted_version_idx') || ' index'"); [ "$last" = '1 column, 1 index' ]; }
chk_cycling() { last="feed requests seen by the fixture: $feed_before -> $feed_after"; [ "$feed_before" -ge 1 ] && [ "$feed_after" -gt "$feed_before" ]; }
chk_no_fixture_req() { last=$(for h in raw.githubusercontent.com publicsuffix.org refdata.test; do printf '%s:%s ' "$h" "$(fx_log "$h" | grep -c .)"; done); [ "$last" = 'raw.githubusercontent.com:0 publicsuffix.org:0 refdata.test:0 ' ]; }
chk_proxy_log_live() { last=$(docker logs "$proxy_id" 2>&1 | grep -c threatnews); [ "$last" -ge 1 ]; }
chk_no_proxy_req() { last=$(docker logs "$proxy_id" 2>&1 | grep -Ec "$refdata_hosts"); [ "$last" = 0 ]; }
chk_no_worker_refdata() { last=$(docker logs "$worker_id" 2>&1 | grep -ci 'reference data'); [ "$last" = 0 ]; }

# ── Scenario: the release tool reviews a candidate snapshot ───────────────

# `gen-refdata -check DIR` builds a candidate snapshot from local upstream files
# (written by the e2e harness from the bundled snapshot, with one change per
# mode), compares it with the committed snapshot and prints the review report.
# Everything runs offline on the host; nothing is written.
bin="$scratch/bin"
mkdir -p "$bin"
refcheck_modes="clean poison-psl poison-alias poison-exchange tiny"
build_tools() {
  (cd "$repo_root" &&
    go build -tags e2e -o "$bin/tt-e2e" ./cmd/threattracker &&
    go build -o "$bin/genref" ./cmd/gen-refdata &&
    go build -tags brokenext -o "$bin/genref-broken" ./cmd/gen-refdata) >"$scratch/tools.log" 2>&1
}
# run_review TOOL MODE [FAULT]: run the tool in -check mode on the fixture files of
# MODE. The report goes to $scratch/report-MODE[-FAULT].txt and the exit status to
# $scratch/rc-MODE[-FAULT].
run_review() {
  local tag=$2${3:+-$3}
  (cd "$repo_root" && env TT_E2E_BREAK="${3:-}" "$bin/$1" -check "$scratch/up-$2" >"$scratch/report-$tag.txt" 2>"$scratch/review.err")
  echo $? >"$scratch/rc-$tag"
}
scn_refcheck() {
  data_before=$(cksum <"$repo_root/internal/extract/data/refdata.json.gz")
  for m in $refcheck_modes; do
    "$bin/tt-e2e" extract-refdata "$scratch/up-$m" "$m" >/dev/null 2>&1 || return 1
    run_review genref "$m"
  done
  data_after=$(cksum <"$repo_root/internal/extract/data/refdata.json.gz")
}
rc_of() { cat "$scratch/rc-$1" 2>/dev/null; }
has() { grep -q -e "$2" "$scratch/report-$1.txt"; } # has TAG PATTERN
chk_tools_built() { last=$(tail -n 5 "$scratch/tools.log"); [ -x "$bin/genref" ] && [ -x "$bin/tt-e2e" ] && [ -x "$bin/genref-broken" ]; }
chk_rc_clean() { last="exit $(rc_of clean); $(tail -n 1 "$scratch/report-clean.txt")"; [ "$(rc_of clean)" = 0 ] && has clean '^review result: 0 failures, 0 warnings$' && has clean '"Zebra Typhoon"'; }
chk_rc_psl() { last="exit $(rc_of poison-psl); $(grep -c 'FAIL canary' "$scratch/report-poison-psl.txt") canary failures"; [ "$(rc_of poison-psl)" = 1 ] && has poison-psl 'FAIL canary evil.com' && has poison-psl 'WARN new wildcard "\*.com"'; }
chk_rc_alias() { last="exit $(rc_of poison-alias); $(grep WARN "$scratch/report-poison-alias.txt")"; [ "$(rc_of poison-alias)" = 0 ] && has poison-alias 'WARN new name "article": made only of ordinary words' && has poison-alias '^review result: 0 failures, 1 warnings$'; }
chk_rc_exchange() { last="exit $(rc_of poison-exchange); $(grep WARN "$scratch/report-poison-exchange.txt")"; [ "$(rc_of poison-exchange)" = 0 ] && has poison-exchange 'WARN new name "Microsoft Exchange": contains a common product, vendor or advisory word' && has poison-exchange '^review result: 0 failures, 1 warnings$'; }
chk_rc_tiny() { last="exit $(rc_of tiny); $(head -n 2 "$scratch/report-tiny.txt")"; [ "$(rc_of tiny)" = 1 ] && has tiny 'FAIL the candidate does not build or is out of bounds'; }
chk_check_writes_nothing() { last="$data_before / $data_after"; [ -n "$data_before" ] && [ "$data_before" = "$data_after" ]; }

# ── Run the positive scenarios ────────────────────────────────────────────

scn_initial
check 'the feed items are stored and extracted (extracted_version = 1 on all three)' chk_extracted_flag
check "CVE ids are linked (upper-cased from 'cve-2023-4966'; B shares CVE-2024-3400)" chk_cves
check 'ATT&CK techniques are linked, and T9999 (not a technique) is not' chk_techs
check 'T9999 is nowhere in tt.item_techniques' chk_t9999
check 'actors are linked under one canonical name (Cozy Bear → APT29, Fancy Bear → APT28); an unknown actor links nothing' chk_actors
check 'item A: every IOC type, value and confidence is as expected (defanged forms refanged)' chk_iocs_a
check 'filters: reserved ranges, versions, file-like names (readme.md, update.zip) and the config benign domain are dropped' chk_dropped
check 'filters: private, loopback and documentation addresses are dropped' chk_private_ip
check "filters: the source's own domain (threatnews.org, also as URL) is dropped" chk_own_domain
check 'filters: benign domains (shipped microsoft.com, configured vendor-internal.net) are dropped' chk_benign
check 'confidence: sha256 0.95, a link-only domain 0.45 and below the same kind in the text' chk_conf
check 'an IOC shared by two items is one tt.iocs row with two links, last_seen_at >= first_seen_at' chk_shared
check 'nothing found in content is ever fetched (no request reached any host named in an item)' chk_never_fetched
check 'worker log: no secret or item text is logged by extraction' bash -c "! docker logs '$worker_id' 2>&1 | grep -q -e badhost -e 'APT29 (Cozy'"

scn_reextract
check 're-extraction is idempotent (same links and confidences, no new tt.iocs rows)' chk_idempotent
check "re-extraction keeps the item's source='llm' row" chk_llm_kept
check 'no (item, ioc) pair is linked twice' chk_no_dups

scn_backfill
check 'backfill: items stored before are extracted (CVE, technique, actor and IOC links)' chk_backfill

scn_hostile
check 'hostile item: the stored text is over 3 MB' chk_hostile_big
check 'hostile item: results stay within the caps (500 IOCs, 200 CVEs) and the item is marked extracted' chk_hostile_caps
check 'hostile item: extraction finished within 30 seconds' chk_hostile_time

scn_no_refdata
check 'no runtime reference data: the worker runs without a tt.reference_data table (the migration does not create one)' chk_no_table
check 'no runtime reference data: tt.items.extracted_version and its index exist' chk_version_col
check 'no runtime reference data: the source scheduler kept cycling during the window (the fixture saw more feed requests), so the logs below are live' chk_cycling
check 'no runtime reference data: the egress proxy log is live (it shows the feed host) and shows no request to raw.githubusercontent.com, publicsuffix.org or refdata.test' chk_proxy_log_live
check 'no runtime reference data: the egress proxy log has no request for an upstream reference data host' chk_no_proxy_req
check 'no runtime reference data: the fixture (which answers every public name) saw no request for raw.githubusercontent.com, publicsuffix.org or refdata.test' chk_no_fixture_req
check 'no runtime reference data: the worker log says nothing about reference data (no refresh, no stored data)' chk_no_worker_refdata

check 'licence: the image ships the complete MITRE ATT&CK, MISP galaxy (CC0) and Public Suffix List (MPL 2.0) notices at /usr/share/doc/threattracker/refdata-NOTICE.txt' chk_notice

check 'release tool: the check tools build offline (the e2e harness, gen-refdata, and gen-refdata with fault selectors)' build_tools
check 'release tool: the three tool binaries exist' chk_tools_built
scn_refcheck
check 'release tool: an ordinary update (one new group) is reported clean (0 failures, 0 warnings) and exits 0' chk_rc_clean
check 'release tool: a candidate with *.com, *.net and *.org wildcards fails the canaries (evil.com, www.evil.net, a.b.example.org), warns about the new wildcards and exits 1' chk_rc_psl
check 'release tool: the alias "article" is reported as a warning (only ordinary words) and exits 0' chk_rc_alias
check 'release tool: the alias "Microsoft Exchange" is reported as a warning (product word) and exits 0' chk_rc_exchange
check 'release tool: a truncated candidate (3 techniques) fails the shape and size checks and exits 1' chk_rc_tiny
check 'release tool: -check writes nothing (the committed snapshot is byte for byte unchanged)' chk_check_writes_nothing

scn_budget
check 'time budget: a dataset with 180,000 names that start with one word is refused by validation (bucket cap)' chk_alias_refused
check 'time budget: extracting a text that repeats that word takes no longer than the budget bound (measured on Extract itself)' chk_alias_time
check 'time budget: a URL followed by 250,000 closing parentheses is extracted within the bound (linear trimming)' chk_url_time

# ── Negative runs: the same checks against deliberately broken builds ─────

# swap_break FAULTS: restart the worker on the broken image with FAULTS switched
# on (comma-separated), and unlock it again.
swap_break() {
  export TT_SRC_IMAGE="$project-broken:local" TT_E2E_BREAK="$1"
  set_config false
  if ! { "${compose[@]}" up -d --no-deps --force-recreate worker && "$repo_root/scripts/unlock.sh"; } >"$scratch/swap.log" 2>&1; then
    fail "start the broken build ($1)"; redact <"$scratch/swap.log" | tail -n 20; return 1
  fi
  worker_id=$(cid worker)
  if ! poll 60 bash -c 'docker logs "$0" 2>&1 | grep -q "source scheduler starting"' "$worker_id"; then
    fail "the broken build ($1) did not start within 60 s"; return 1
  fi
}

echo "negative: building the broken image"
if docker build -q --build-arg GO_TAGS="e2e brokenext" -t "$project-broken:local" "$repo_root" >"$scratch/nb.log" 2>&1; then pass 'build the deliberately broken image'; else fail 'build the deliberately broken image'; redact <"$scratch/nb.log" | tail -n 20; exit 1; fi

# Each leak_* function succeeds only when the broken build left positive
# evidence of the forbidden thing in the database; none of them can pass on an
# error, because they all count rows of data the suite knows it created.
leak_private_ip() { three_extracted && last=$(sql "SELECT count(*) FROM tt.iocs WHERE type='ipv4' AND value_norm IN ('10.1.2.3','192.168.0.7','203.0.113.5','127.0.0.1')") && [ "$last" -ge 1 ]; }
leak_own_domain() { three_extracted && last=$(sql "SELECT count(*) FROM tt.iocs WHERE value_norm LIKE '%threatnews.org%'") && [ "$last" -ge 1 ]; }
leak_benign() { three_extracted && last=$(sql "SELECT count(*) FROM tt.iocs WHERE value_norm LIKE '%microsoft.com%' OR value_norm LIKE '%vendor-internal.net%'") && [ "$last" -ge 1 ]; }
leak_t9999() { three_extracted && last=$(sql "SELECT count(*) FROM tt.item_techniques WHERE technique_id='T9999'") && [ "$last" -ge 1 ]; }
leak_conf() {
  three_extracted || return 1
  local a sha dom_link dom_text
  a=$(item_id $base/a1)
  sha=$(sql "SELECT round(l.confidence::numeric,2) FROM tt.item_iocs l JOIN tt.iocs i ON i.id=l.ioc_id WHERE i.type='sha256' AND l.item_id=$a")
  dom_link=$(sql "SELECT round(l.confidence::numeric,2) FROM tt.item_iocs l JOIN tt.iocs i ON i.id=l.ioc_id WHERE i.value_norm='linkonly.example-bad.org' AND l.item_id=$a")
  dom_text=$(sql "SELECT round(l.confidence::numeric,2) FROM tt.item_iocs l JOIN tt.iocs i ON i.id=l.ioc_id WHERE i.value_norm='badhost.com' AND l.item_id=$a")
  last="sha256=$sha link-only=$dom_link text=$dom_text"
  [ "$sha" = 0.90 ] && [ "$dom_link" = 0.90 ] && [ "$dom_text" = 0.90 ]
}
leak_delete_llm() {
  is_extracted "$a" || return 1
  last=$(sql "SELECT (SELECT count(*) FROM tt.item_iocs WHERE item_id=$a AND source='llm') || ' llm links, ' || (SELECT count(*) FROM tt.iocs WHERE value_norm='llm-found.example-llm.org') || ' llm ioc rows'")
  [ "$last" = '0 llm links, 1 llm ioc rows' ]
}
leak_no_backfill() { three_extracted && last=$(sql "SELECT count(*) FROM tt.items WHERE canonical_url LIKE '$base/pre%' AND extracted_version = 0") && [ "$last" = 2 ]; }

echo "negative: filters and validation (private IPs kept, own domain kept, benign kept, flat confidence, unvalidated techniques)"
if swap_break private-ip,own-domain,benign,confidence,tech-unvalidated; then
  scn_initial
  expect_leak 'with the private-range filter removed, private, loopback and documentation addresses are stored' leak_private_ip
  expect_leak "with the own-domain filter removed, the source's own domain is stored" leak_own_domain
  expect_leak 'with the benign list removed, microsoft.com and the configured domain are stored' leak_benign
  expect_leak 'with every confidence set to 0.9, the sha256 is not 0.95 and a link-only domain is not lower' leak_conf
  expect_leak 'with technique validation removed, T9999 is stored' leak_t9999
fi
echo "negative: re-extraction deletes llm rows"
if swap_break delete-llm; then
  scn_initial
  scn_reextract
  expect_leak "with the delete widened to every source, the item's llm link is gone after re-extraction" leak_delete_llm
fi
echo "negative: no IOC cap"
if swap_break nocap; then
  scn_initial
  scn_hostile
  expect_leak 'with the cap removed the hostile item stores more than 500 IOCs' leak_hostile_caps
fi
echo "negative: no backfill"
if swap_break no-backfill; then
  scn_initial
  for n in 1 2; do
    sql "INSERT INTO tt.items (source_id, canonical_url, url_hash, content_hash, title, title_norm, text_sanitized)
      VALUES ('fx-extract', '$base/pre$n', sha256(convert_to('pre$n', 'UTF8')), sha256(convert_to('pre${n}c', 'UTF8')), 'Pre-existing $n', 'pre-existing $n', '<p>CVE-2021-44228</p>')" >/dev/null
  done
  sleep 8
  expect_leak 'with the backfill job off, items stored before stay unextracted' leak_no_backfill
fi
echo "negative: the release tool with its checks removed"
leak_review_canary() {
  run_review genref-broken poison-psl no-review-canary
  last="exit $(rc_of poison-psl-no-review-canary); $(grep -c 'FAIL' "$scratch/report-poison-psl-no-review-canary.txt") FAIL lines"
  [ "$(rc_of poison-psl-no-review-canary)" = 0 ] && has poison-psl-no-review-canary '"\*.com"' && ! has poison-psl-no-review-canary 'FAIL'
}
leak_review_quality() {
  run_review genref-broken poison-alias no-review-quality
  run_review genref-broken poison-exchange no-review-quality
  last="alias: $(tail -n 1 "$scratch/report-poison-alias-no-review-quality.txt"); exchange: $(tail -n 1 "$scratch/report-poison-exchange-no-review-quality.txt")"
  has poison-alias-no-review-quality '"article"' && has poison-exchange-no-review-quality '"Microsoft Exchange"' &&
    has poison-alias-no-review-quality '^review result: 0 failures, 0 warnings$' && has poison-exchange-no-review-quality '^review result: 0 failures, 0 warnings$'
}
expect_leak 'with the canary checks removed, the candidate with *.com, *.net and *.org wildcards passes with no failure (exit 0)' leak_review_canary
expect_leak 'with the name quality checks removed, "article" and "Microsoft Exchange" are accepted without a warning' leak_review_quality

echo "negative: hostile work against the time budget"
leak_alias_validated() { hostile_out=$negout1; hostile_note; [ "$(hv validate)" = accepted ]; }
leak_slow() { hostile_note; [ "$(hv within)" = 0 ] && [ -n "$(hv extract_ms)" ] && [ "$(hv extract_ms)" -gt "$(hv bound_ms)" ]; }
chk_inloop_alone() { hostile_out=$negout1; hostile_note; [ "$(hv within)" = 1 ] && [ "$(hv extract_ms)" -ge 1500 ]; }
leak_alias_slow() { hostile_out=$negout2; leak_slow; }
leak_url_slow() { hostile_out=$negout3; leak_slow; }
run_hostile "$project-broken:local" alias-bucket no-bucket-cap
negout1=$hostile_out
run_hostile "$project-broken:local" alias-bucket no-bucket-cap,no-inloop-deadline
negout2=$hostile_out
run_hostile "$project-broken:local" url-parens url-trim-quadratic
negout3=$hostile_out
expect_leak 'with the bucket cap removed, the hostile 180,000-name dataset passes validation' leak_alias_validated
check 'with only the bucket cap removed, the in-loop deadline still stops extraction inside the bound (it runs to the 2 s deadline)' chk_inloop_alone
expect_leak 'with the bucket cap and the in-loop deadline removed, extracting one item takes longer than the bound' leak_alias_slow
expect_leak 'with linear trimming and the length check removed, 250,000 parentheses take longer than the bound' leak_url_slow

# A negative proof that was skipped (its broken build did not start) is not a
# pass: a full run must execute exactly the number of proofs it was written with.
printf 'negative proofs executed: %s (expected %s)\n' "$neg_ran" "$neg_expected"
if [ "$neg_ran" -eq "$neg_expected" ]; then pass "every negative proof ran ($neg_ran of $neg_expected)"; else fail "negative proofs executed: $neg_ran, expected $neg_expected"; fi

[ "$failed" -eq 0 ]
