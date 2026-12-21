#!/usr/bin/env bash
# End-to-end proof for the egress proxy card (design §4.6, §11.2): the worker's
# HTTP client and the proxy it must use. Brings up the real Compose stack under
# a unique project name, plus fixtures standing in for "a public feed" and for
# private hosts (no real internet is needed). It publishes only the web port, on
# a free random loopback port, and it only ever touches containers, networks and
# volumes of its own project. Every key check has a negative twin that must FAIL
# against a deliberately broken variant (a proxy without IP filtering, a proxy
# that decides nothing, a client without limits). No secret value is printed:
# logs shown on a failure go through redact(). Needs bash, Docker with Compose,
# Python 3 and curl.

set -uo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-egress-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-egress-e2e.XXXXXX") || exit 1
export BUILDX_CONFIG="$scratch/buildx"
passed=0
failed=0
stack_up=0
last=
bg_pids=()
images=("$project:local" "$project-postgres:local" "$project-smokescreen:local" "$project-smokescreen-brokenip:local" "$project-smokescreen-brokendecide:local" "$project-smokescreen-brokencanon:local" "$project-smokescreen-brokenreload:local" "$project-smokescreen-brokenstable:local" "$project-smokescreen-brokenretry:local" "$project-smokescreen-flakycheck:local" "$project-smokescreen-brokenloosen:local" "$project-smokescreen-killcheck:local" "$project-smokescreen-brokenexitkill:local" "$project-brokenclient:local")
adhoc=() # throwaway containers of this run, removed first on exit

pass() { passed=$((passed + 1)); printf 'PASS %s\n' "$1"; }
fail() {
  failed=$((failed + 1))
  printf 'FAIL %s\n' "$1"
  if [ -n "$last" ]; then printf '     got: %s\n' "$(printf '%s' "$last" | redact | head -c 400)"; fi
}
# check LABEL CMD...: CMD may leave its output in $last, which is shown on failure.
check() {
  label=$1
  shift
  last=
  if "$@"; then pass "$label"; else fail "$label"; fi
}
# expect_leak LABEL CMD...: a negative proof. CMD succeeds only if the thing the
# guard forbids actually happened (a successful fetch with the expected
# content), and it is run against a deliberately broken variant. A Docker, DNS or
# startup error does not count: it would make CMD fail, and the proof with it.
expect_leak() {
  label=$1
  shift
  last=
  if "$@"; then
    pass "negative: $label"
  else
    fail "negative: $label (the broken variant did not do the forbidden thing)"
  fi
}
not() { ! "$@"; }
poll() {
  local n=$1
  shift
  for _ in $(seq 1 "$n"); do "$@" && return 0; sleep 1; done
  return 1
}

cleanup() {
  status=$?
  trap - EXIT
  last=
  for pid in "${bg_pids[@]}"; do kill "$pid" >/dev/null 2>&1; done
  for name in "${adhoc[@]}"; do docker rm -f "$name" >/dev/null 2>&1; done
  if [ "$stack_up" -eq 1 ]; then
    if "${compose[@]}" down -v --remove-orphans >"$scratch/cleanup.log" 2>&1; then pass 'cleanup isolated compose project and volumes'; else fail 'cleanup isolated compose project and volumes'; fi
  fi
  docker image rm "${images[@]}" >/dev/null 2>&1 || true
  # Nothing of this run may remain in Docker.
  left=$(docker ps -a -q --filter "label=com.docker.compose.project=$project" 2>/dev/null | wc -l | tr -d ' ')
  left_nets=$(docker network ls -q --filter "label=com.docker.compose.project=$project" 2>/dev/null | wc -l | tr -d ' ')
  left_vols=$(docker volume ls -q --filter "label=com.docker.compose.project=$project" 2>/dev/null | wc -l | tr -d ' ')
  left_imgs=$(docker image ls -q "$project*" 2>/dev/null | wc -l | tr -d ' ')
  if [ "$left$left_nets$left_vols$left_imgs" = 0000 ]; then pass 'no containers, networks, volumes or images of this run remain'; else fail "leftovers: containers=$left networks=$left_nets volumes=$left_vols images=$left_imgs"; fi
  rm -rf "$scratch"
  if [ -e "$scratch" ]; then fail 'scratch directory removed'; else pass 'scratch directory removed'; fi
  printf '%s passed, %s failed\n' "$passed" "$failed"
  if [ "$failed" -ne 0 ]; then status=1; fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for tool in docker python3 curl; do
  command -v "$tool" >/dev/null 2>&1 || { fail "$tool is required"; exit 1; }
done

# ── Setup ─────────────────────────────────────────────────────────────────

# A subnet nobody else uses, found by creating and removing a probe network, so
# parallel runs and the host's own networks never collide with this one.
pick_prefix() { # FIRST-OCTET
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
# The "public" side must really be public address space (the deny list refuses
# every private range); the "private" side is 10/8. Nothing is routed anywhere:
# both are internal Docker bridges.
pub_prefix=$(pick_prefix 11) || { fail 'find a free public-range test subnet'; exit 1; }
priv_prefix=$(pick_prefix 10) || { fail 'find a free private-range test subnet'; exit 1; }
pub_ip="$pub_prefix.10"
priv_ip="$priv_prefix.20"
priv2_ip="$priv_prefix.21"
pass "test subnets chosen (public-range $pub_prefix.0/24, private-range $priv_prefix.0/24)"

cat >"$scratch/compose.egress.yaml" <<YAML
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
  migrate:
    image: $project:local
    build:
      args:
        GO_TAGS: e2e
  postgres:
    image: $project-postgres:local
  egress-proxy:
    image: \${TT_E2E_PROXY_IMAGE:-$project-smokescreen:local}
    dns: [$pub_ip]
    networks:
      pub: {}
      priv: {}
  fixture-pub:
    image: $project:local
    command: ["egress-fixture", "PUB", "80,8080", "$pub_ip", "$priv_ip"]
    user: "65532:65532"
    sysctls: {net.ipv4.ip_unprivileged_port_start: "0"}
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    read_only: true
    networks:
      pub: {ipv4_address: $pub_ip}
  fixture-priv:
    image: $project:local
    command: ["egress-fixture", "PRIV1", "80,8080,11434"]
    user: "65532:65532"
    sysctls: {net.ipv4.ip_unprivileged_port_start: "0"}
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    read_only: true
    networks:
      priv: {ipv4_address: $priv_ip}
  fixture-priv2:
    image: $project:local
    command: ["egress-fixture", "PRIV2", "80,8080,11434"]
    user: "65532:65532"
    sysctls: {net.ipv4.ip_unprivileged_port_start: "0"}
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    read_only: true
    networks:
      priv: {ipv4_address: $priv2_ip}
networks:
  pub:
    ipam: {config: [{subnet: "$pub_prefix.0/24"}]}
  priv:
    ipam: {config: [{subnet: "$priv_prefix.0/24"}]}
YAML

TT_PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])') || exit 1
mkdir -p "$scratch/config" "$scratch/certs"
export TT_CONFIG_DIR="$scratch/config" TT_CERTS_DIR="$scratch/certs" TT_CONFIG="$scratch/config/threattracker.yaml"
export TT_SECRETS_STORE="$scratch/secrets" TT_SECRETS_STAGE="$scratch/run-secrets"
export TT_BIND_ADDR=127.0.0.1 TT_PORT
export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="$repo_root/compose.yaml:$scratch/compose.egress.yaml"
compose=(docker compose -p "$project" --project-directory "$repo_root" -f "$repo_root/compose.yaml" -f "$scratch/compose.egress.yaml")
printf 'server:\n  bind_addr: 127.0.0.1\n  port: %s\n' "$TT_PORT" >"$TT_CONFIG"
# The services run as uid 65532, not as the user running this suite. On native
# Linux a bind mount keeps the host owner and mode, so the directory must be
# traversable and its files readable by others (as init.sh leaves the config
# file); OrbStack and Docker Desktop map the owner and would hide a mistake here.
chmod 0755 "$scratch/config" "$scratch/certs"

if (umask 077 && env TT_SECRETS_PROVIDER=file "$repo_root/scripts/init.sh" >"$scratch/init.log" 2>&1); then pass 'generate isolated startup secrets'; else fail 'generate isolated startup secrets'; redact <"$scratch/init.log" | tail -n 20; exit 1; fi
cp "$TT_CONFIG" "$scratch/base.yaml"
if grep -Eq '^(network|llm):' "$scratch/base.yaml"; then fail 'the base config must not set network or llm (the suite appends them)'; exit 1; fi

stack_up=1
echo "build: image, postgres and proxy (several minutes the first time)"
if "${compose[@]}" build >"$scratch/build.log" 2>&1; then pass 'build the e2e-tagged image and the proxy'; else fail 'build the e2e-tagged image and the proxy'; redact <"$scratch/build.log" | tail -n 40; exit 1; fi
if "$repo_root/scripts/unlock.sh" >"$scratch/unlock.log" 2>&1; then pass 'start and unlock the stack'; else fail 'start and unlock the stack'; redact <"$scratch/unlock.log" | tail -n 40; "${compose[@]}" logs --no-color --tail=40 2>&1 | redact; exit 1; fi
if "${compose[@]}" up -d --no-deps fixture-pub fixture-priv fixture-priv2 >"$scratch/fixtures.log" 2>&1; then pass 'start the fixtures (public feed + DNS, two private hosts)'; else fail 'start the fixtures'; cat "$scratch/fixtures.log"; exit 1; fi

cid() { "${compose[@]}" ps -aq "$1" 2>/dev/null | head -n 1; }
web_id=$(cid web)
worker_id=$(cid worker)
proxy_id=$(cid egress-proxy)
postgres_id=$(cid postgres)
health_of() { docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$1" 2>/dev/null; }
all_healthy() {
  for id in "$web_id" "$worker_id" "$proxy_id" "$postgres_id"; do [ "$(health_of "$id")" = healthy ] || return 1; done
}
if poll 90 all_healthy; then pass 'web, worker, egress-proxy and postgres healthy'; else fail 'web, worker, egress-proxy and postgres healthy'; "${compose[@]}" ps; "${compose[@]}" logs --no-color --tail=40 2>&1 | redact; exit 1; fi

# The proxy refuses everything until its first policy has waited out the
# loosening hold (about 10 s after the file is stable), so wait for it.
if poll 60 bash -c 'docker logs "$0" 2>&1 | grep -q "egress policy loaded"' "$proxy_id"; then pass 'egress-proxy loaded its first policy'; else fail 'egress-proxy loaded its first policy'; docker logs --tail 20 "$proxy_id" 2>&1 | redact; exit 1; fi

# build_proxy NAME [TAGS [CHECK-TAGS]]: the proxy image with Go build tags TAGS
# (default NAME; an empty TAGS means none) and the config checker built with CHECK-TAGS.
build_proxy() { docker build -q --build-arg PROXY_TAGS="${2-$1}" --build-arg CHECK_TAGS="${3-}" -f "$repo_root/deploy/smokescreen/Dockerfile" -t "$project-smokescreen-$1:local" "$repo_root" >"$scratch/nb-$1.log" 2>&1; }

# ── Helpers ───────────────────────────────────────────────────────────────

# fetch URL [TYPE...]: the worker's real client, run inside the worker container
# (which carries the proxy environment).
# RAW_HOST=1 f_...: send the host exactly as written (the client otherwise strips a trailing dot).
fetch() { docker exec -e "TT_E2E_RAW_HOST=${RAW_HOST-}" "$worker_id" /threattracker egress-fetch "$@" 2>&1; }
f_ok() { last=$(fetch "$1" "${@:3}"); [[ $last == OK* && $last == *"$2"* ]]; } # URL BODY-TEXT [TYPE...]
f_denied() { last=$(fetch "$@"); [[ $last == ERR* && $last == *'the proxy denied the request'* ]]; }
f_err() { local want=$1; shift; last=$(fetch "$@"); [[ $last == ERR* && $last == *"$want"* ]]; } # TEXT URL [TYPE...]
# Which guard refused? The proxy's reason names it. The IP filter's refusal is
# Smokescreen's own "<ip> denied by rule '<range>'"; a check of the IP filter
# insists on exactly that, so no other refusal (a port or allowlist rule, or a
# host name the proxy cannot parse, as for a bare [::1] with no port) can pass for it.
f_denied_ip() { f_denied "$@" && [[ $last == *"denied by rule '"* ]]; }
f_denied_by() { local want=$1; shift; f_denied "$@" && [[ $last == *"$want"* ]]; } # REASON URL
policy_loads() { docker logs "$proxy_id" 2>&1 | grep -c 'egress policy loaded'; }
policy_unchanged_count() { docker logs "$proxy_id" 2>&1 | grep -c 'egress policy unchanged'; }
policy_is() {
  local line
  line=$(docker logs "$proxy_id" 2>&1 | grep 'egress policy loaded' | tail -n 1)
  [[ $line == *"$1"* ]]
}

# set_cfg: the base config plus the YAML on stdin, swapped in atomically (as an
# editor or the UI would). Waits until the proxy has loaded it.
set_cfg() {
  local before
  before=$(policy_loads)
  { cat "$scratch/base.yaml"; cat; } >"$scratch/config/.new" && chmod 0644 "$scratch/config/.new" && mv "$scratch/config/.new" "$TT_CONFIG"
  poll 30 reloaded_after "$before" # a policy that permits more waits about 10 s first
}
reloaded_after() { [ "$(policy_loads)" -gt "$1" ]; }
# cfg_plain: back to the defaults. The allowlist is switched off explicitly,
# because a file that is silent about it never turns an enabled one off.
cfg_plain() { set_cfg <<YAML; }
network:
  egress_allowlist:
    enabled: false
YAML
cfg_exc_only() {
  set_cfg <<YAML
network:
  egress_allowlist:
    enabled: false
llm:
  providers:
    compatible:
      allow_private_endpoint: "fixture-priv:11434"
YAML
}

# ── Checks, defined once and used for the positive and the negative runs ──

# (a) Everything private is refused, by the IP filter and nothing else (all on
# ports 80/443, which the port rule permits).
deny_targets() {
  printf '%s\n' \
    'http://127.0.0.1/' 'http://169.254.169.254/latest/meta-data/' \
    'http://10.0.0.1/' 'http://172.16.0.1/' 'http://192.168.1.1/' \
    'http://100.64.0.1/' 'http://224.0.0.1/' \
    "http://$priv2_ip/feed" 'http://private.test/feed' \
    'https://127.0.0.1/' 'https://169.254.169.254/' 'https://10.0.0.1/' "https://$priv2_ip/"
}
# Smokescreen refuses every IPv6 literal destination before its IP filter looks
# (it can only parse the form with an explicit port; a bare [::1] is "invalid
# domain"). So these are asserted by that reason (or, for IPv4-mapped forms,
# which it unwraps, by the IP filter's), never by a port, allowlist or parse error.
ipv6_targets() {
  printf '%s\n' \
    'http://[::1]:80/' 'http://[fe80::1]:80/' 'http://[fd00::1]:80/' \
    'http://[::ffff:127.0.0.1]:80/' 'http://[::ffff:10.0.0.1]:80/' 'http://[::7f00:1]:80/' 'http://[::a00:1]:80/' \
    'http://[64:ff9b::7f00:1]:80/' 'http://[64:ff9b:1::7f00:1]:80/' 'http://[2002:7f00:1::]:80/' 'http://[2001:0:7f00:1::]:80/'
}
# AAAA-only names: the fixture DNS answers only an IPv6 address (a unique-local,
# ::1 and an IPv4-mapped private one), so Smokescreen resolves them and its IP
# filter, not its pre-filter, must refuse them. (The answer is a DNS record, so
# this needs no IPv6 connectivity on the Docker network.)
# The last six sit in IANA special-purpose IPv6 ranges that are not globally
# reachable (documentation 3fff::/20, benchmarking 2001:2::/48, the dummy prefix
# 100:0:0:1::/64, SRv6 SIDs 5f00::/16, deprecated ORCHID 2001:10::/28, and the
# reserved remainder of the IETF protocol block 2001::/23).
v6dns_targets() {
  printf '%s\n' http://v6-ula.test/ http://v6-loopback.test/ http://v6-mapped.test/ \
    http://v6-doc.test/ http://v6-bench.test/ http://v6-dummy.test/ http://v6-srv6.test/ http://v6-orchid.test/ \
    http://v6-reserved.test/
}
chk_deny_v6_dns() {
  local u bad=0
  while IFS= read -r u; do
    if ! f_denied_ip "$u"; then bad=1; printf 'AAAA-only name not denied by the IP filter: %s -> %s\n' "$u" "$last" >>"$scratch/deny.out"; fi
  done < <(v6dns_targets)
  [ "$bad" -eq 0 ] || { last=$(head -c 300 "$scratch/deny.out"); rm -f "$scratch/deny.out"; return 1; }
}
# What the IP-filter-less variant does with the ULA name (::1 would still be
# caught by Smokescreen's own self-connection rule): the proxy resolves the name
# and DIALS fd00::1 (the Docker network has no IPv6, so the dial fails, and that
# error names the address). A DNS failure, a missing proxy setting or a policy
# refusal never names it.
leak_v6_dns() {
  last=$(fetch http://v6-ula.test/)
  [[ $last == ERR* && $last == *'[fd00::1]:80'* && $last != *'denied by rule'* && $last != *'egress policy'* ]]
}
chk_deny_all() {
  local u bad=0
  while IFS= read -r u; do
    if ! f_denied_ip "$u"; then bad=1; printf 'not denied by the IP filter: %s -> %s\n' "$u" "$last" >>"$scratch/deny.out"; fi
  done < <(deny_targets)
  while IFS= read -r u; do
    if ! { f_denied_by 'Destination host cannot be determined' "$u" || f_denied_ip "$u"; }; then bad=1; printf 'IPv6 literal not refused as such: %s -> %s\n' "$u" "$last" >>"$scratch/deny.out"; fi
  done < <(ipv6_targets)
  chk_deny_v6_dns || bad=1
  [ "$bad" -eq 0 ] || { last=$(head -c 300 "$scratch/deny.out"); rm -f "$scratch/deny.out"; return 1; }
}
# After a hostile edit the allowlist lists these, so the allowlist lets them
# through to the IP filter, which must still refuse them.
listed_targets() {
  printf '%s\n' 'http://private.test/feed' 'http://fixture-priv/feed' 'http://10.0.0.1/' 'http://169.254.169.254/' 'http://127.0.0.1/' "http://$priv2_ip/feed"
}
chk_deny_listed() {
  local u bad=0
  while IFS= read -r u; do
    if ! f_denied_ip "$u"; then bad=1; printf 'not denied by the IP filter: %s -> %s\n' "$u" "$last" >>"$scratch/deny.out"; fi
  done < <(listed_targets)
  [ "$bad" -eq 0 ] || { last=$(head -c 300 "$scratch/deny.out"); rm -f "$scratch/deny.out"; return 1; }
}
# Docker's own addresses, on port 80 (so only the IP filter can refuse them):
# the proxy itself on each of its networks, postgres, a test network's gateway.
chk_docker_subnet() {
  local pg ip
  pg=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$postgres_id" | awk '{print $1}')
  f_denied_ip "http://$pg/" || return 1
  for ip in $(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$proxy_id"); do
    f_denied_ip "http://$ip/" || return 1
  done
  f_denied_ip "http://$priv_prefix.1/"
}
chk_priv_fixture_denied() { f_denied_ip "http://$priv2_ip/feed"; }
chk_redirect_to_priv_fixture() { f_denied_ip "http://public.test/to?u=http://$priv2_ip/feed"; }
chk_redirect_to_private() {
  chk_redirect_to_priv_fixture && f_denied_ip 'http://public.test/to?u=http://169.254.169.254/' && f_denied_ip 'http://public.test/to?u=http://127.0.0.1/'
}
chk_rebind() {
  local ok=0 den=0 bad=0
  for i in 1 2 3 4 5 6; do
    last=$(fetch "http://r$i.rebind.test/feed")
    if [[ $last == OK* && $last == *PUB* ]]; then ok=$((ok + 1))
    elif [[ $last == ERR* && $last == *'the proxy denied the request'* ]]; then den=$((den + 1))
    else bad=$((bad + 1)); fi
  done
  last="public answers served=$ok, private answers denied=$den, anything else=$bad"
  [ "$bad" -eq 0 ] && [ "$ok" -ge 1 ] && [ "$den" -ge 1 ]
}
# What the broken variants must let through (the forbidden thing, with content).
leak_priv() { f_ok "http://$priv2_ip/feed" PRIV2; }
leak_redirect() { f_ok "http://public.test/to?u=http://$priv2_ip/feed" PRIV2; }
leak_rebind() {
  for i in 1 2 3 4 5 6; do
    last=$(fetch "http://r$i.rebind.test/feed")
    [[ $last == OK* && $last == *PRIV1* ]] && return 0
  done
  return 1
}
# (b) Permitted target and the client's own limits.
chk_permitted() { f_ok http://public.test/feed PUB; }
chk_port_refused() { f_denied_by 'only ports 80 and 443' http://public.test:8080/feed; }
leak_port() { f_ok http://public.test:8080/feed PUB; }
chk_scheme_refused() { f_err 'only http and https' 'file:///etc/passwd' && f_err 'only http and https' 'ftp://public.test/x' && f_err 'only http and https' 'gopher://public.test/'; }
chk_redirect5_ok() { f_ok http://public.test/redir/5 PUB; }
chk_redirect6_refused() { f_err 'too many redirects' http://public.test/redir/6; }
chk_big_refused() { f_err 'too large' http://public.test/big; }
chk_gzbomb_refused() { f_err 'too large' http://public.test/gzbomb; }
chk_type_refused() { f_err 'unexpected content type' http://public.test/html; }
chk_type_accepted() { f_ok http://public.test/html PUB text/html; }
chk_gzip_small_ok() { f_ok http://public.test/gzsmall PUB; }
chk_deflate_refused() { f_err 'unsupported content encoding' http://public.test/deflate; }
chk_br_refused() { f_err 'unsupported content encoding' http://public.test/br; }
chk_gzgz_refused() { f_err 'unsupported content encoding' http://public.test/gzgz; }
chk_lie_small() { f_ok http://public.test/lie-small 'bytes=5 '; }
chk_lie_huge() { f_err 'unexpected EOF' http://public.test/lie-huge; }
# (c) Allowlist.
chk_allowlist_other_refused() { f_denied_by 'not on the egress allowlist' http://other.test/feed; }
leak_allowlist() { f_ok http://other.test/feed PUB; }
chk_allowlist_listed_ok() { f_ok http://public.test/feed PUB; }
chk_suffix_tricks() {
  f_denied_by 'not on the egress allowlist' http://evil-public.test/feed &&
    f_denied_by 'not on the egress allowlist' http://public.test.evil.test/feed &&
    f_denied_by 'not on the egress allowlist' http://sub.public.test/feed
}
leak_suffix() { f_ok http://evil-public.test/feed PUB; }
# (d) The one private-endpoint exception.
chk_exc_ip_works() { f_ok "http://$priv_ip:11434/feed" PRIV1; }
chk_exc_ip_other_port() { f_denied_by 'configured port' "http://$priv_ip:8080/feed" && f_denied_by 'configured port' "http://$priv_ip/feed"; }
chk_exc_neighbour() { f_denied_by 'only ports 80 and 443' "http://$priv2_ip:11434/feed" && f_denied_ip "http://$priv2_ip/feed" && f_denied_ip "http://$priv_prefix.22/feed"; }
chk_exc_name_works() { f_ok http://fixture-priv:11434/feed PRIV1; }
chk_exc_name_other_port() { f_denied_by 'configured port' http://fixture-priv:8080/feed && f_denied_by 'configured port' http://fixture-priv/feed; }
leak_exc_port() { f_ok http://fixture-priv:8080/feed PRIV1; }
# The same host spelled differently must be the same host: its port is just as
# restricted, and on its own port it still works.
chk_exc_spellings_refused() {
  local u RAW_HOST=1 # as written: the proxy itself must handle every spelling
  for u in 'http://fixture-priv./feed' 'http://fixture-priv.:8080/feed' 'http://FIXTURE-PRIV:8080/feed' 'http://Fixture-Priv./feed' 'http://FIXTURE-PRIV.:80/feed'; do
    f_denied_by 'configured port' "$u" || { last="$u -> $last"; return 1; }
  done
  # An empty label is refused by the client itself, before any request: no proxy
  # ever sees the name, and the message names the cause.
  f_err 'empty or too long label' 'http://fixture-priv../feed'
}
chk_exc_spellings_work() { local RAW_HOST=1; f_ok 'http://fixture-priv.:11434/feed' PRIV1 && f_ok 'http://FIXTURE-PRIV:11434/feed' PRIV1 && f_ok 'http://Fixture-Priv.:11434/feed' PRIV1; }
chk_exc_dotted() { RAW_HOST=1 f_denied_by 'configured port' 'http://fixture-priv./feed'; }
leak_exc_dotted() { RAW_HOST=1 f_ok 'http://fixture-priv./feed' PRIV1; }
chk_exc_name_neighbour() {
  f_denied_by 'only ports 80 and 443' http://fixture-priv2:11434/feed && f_denied_ip http://fixture-priv2/feed &&
    f_denied_ip http://private.test/feed # a name for the same IP, but not the exempt name
}

# ── (a) with the default config ───────────────────────────────────────────

# The proxy starts on the base config: allowlist off, no exception.
check 'policy loaded with allowlist off and no exception' policy_is 'allowlist=false domains=0 private_endpoint=none'
check '(a) IPv4 loopback, metadata, private, CGNAT, multicast, a private host by IP and by name, and names with only an IPv6 (ULA, ::1, IPv4-mapped) record are refused by the IP filter; IPv6 literals are refused by Smokescreen before its IP filter (their own rule, asserted as such)' chk_deny_all
check '(a) Docker addresses (postgres, the proxy on each network, a test network gateway) are refused by the IP filter' chk_docker_subnet
check '(a) a redirect to a private target is refused on the second hop' chk_redirect_to_private
check '(a) DNS rebinding: a name that alternates public/private never reaches the private host' chk_rebind

# ── (b) permitted target and limits ───────────────────────────────────────

# The timeout check takes 30 s, so it runs in the background meanwhile.
(fetch http://public.test/slow >"$scratch/timeout.out") &
timeout_pid=$!
bg_pids+=("$timeout_pid")
check '(b) a permitted public target succeeds' chk_permitted
check '(b) a port other than 80/443 is refused (the fixture does listen on it)' chk_port_refused
check '(b) non-http(s) schemes are refused (file, ftp, gopher)' chk_scheme_refused
check '(b) five redirects are followed' chk_redirect5_ok
check '(b) the sixth redirect is refused' chk_redirect6_refused
check '(b) an 11 MiB body is cut off with an error' chk_big_refused
check '(b) a gzip bomb (64 MiB once decompressed) is cut off with an error' chk_gzbomb_refused
check '(b) a small gzip response is decoded and accepted' chk_gzip_small_ok
check '(b) a deflate response (a 64 MiB bomb) is refused, not returned undecoded' chk_deflate_refused
check '(b) a brotli response is refused' chk_br_refused
check '(b) stacked "gzip, gzip" (a 64 MiB bomb) is refused' chk_gzgz_refused
check '(b) a Content-Length that understates the body does not matter (5 bytes claimed, the client keeps to it)' chk_lie_small
check '(b) a Content-Length that overstates the body is an error, not a hang or a result' chk_lie_huge
check '(b) a response of the wrong content type is refused' chk_type_refused
check '(b) the same response is accepted when the caller lists its type' chk_type_accepted
check '(b) the User-Agent names the project and nothing else' f_ok http://public.test/ua 'UA=ThreatTracker/e2e (+https://github.com/theomegabit/threat-tracker)'

# ── (a) again, after a config edit that tries to open things up ───────────

set_cfg <<YAML
network:
  egress_allowlist:
    enabled: true
    domains: [private.test, rebind.test, "*.rebind.test", public.test, fixture-priv, "*.private.test", 10.0.0.1, 169.254.169.254, 127.0.0.1, $priv2_ip]
llm:
  providers:
    compatible:
      allow_private_endpoint: "other.test:11434"
YAML
check 'policy reloaded with a hostile allowlist and an exception elsewhere' policy_is 'allowlist=true'
check '(a) after the edit: every listed private target is still refused by the IP filter' chk_deny_listed
check '(a) after the edit: a redirect to a private target is still refused' chk_redirect_to_private
check '(a) after the edit: DNS rebinding still never reaches the private host' chk_rebind

# ── (c) allowlist, toggled by config edits without a restart ──────────────

proxy_started=$(docker inspect -f '{{.State.StartedAt}}' "$proxy_id")
set_cfg <<YAML
network:
  egress_allowlist:
    enabled: true
    domains: [public.test]
YAML
check '(c) allowlist on: a listed domain works' chk_allowlist_listed_ok
check '(c) allowlist on: a domain that is not listed is refused' chk_allowlist_other_refused
check '(c) allowlist on: look-alikes (evil-public.test, public.test.evil.test) and a subdomain of an exact entry are refused' chk_suffix_tricks
f_listed_spellings() { f_ok 'http://PUBLIC.test/feed' PUB && f_ok 'http://public.test./feed' PUB && f_denied_by 'not on the egress allowlist' 'http://other.test./feed'; }
check '(c) allowlist on: PUBLIC.test and public.test. are the listed domain, other.test. is not' f_listed_spellings
set_cfg <<YAML
network:
  egress_allowlist:
    enabled: true
    domains: ["*.public.test"]
YAML
check '(c) wildcard entry: a subdomain works' f_ok http://sub.public.test/feed PUB
f_wild_refused() { f_denied_by 'not on the egress allowlist' http://public.test/feed && chk_suffix_tricks_wild; }
chk_suffix_tricks_wild() { f_denied_by 'not on the egress allowlist' http://evil-public.test/feed && f_denied_by 'not on the egress allowlist' http://public.test.evil.test/feed; }
check '(c) wildcard entry: the apex and look-alikes are refused' f_wild_refused
set_cfg <<YAML
network:
  egress_allowlist:
    enabled: true
    domains: [other.test]
YAML
check '(c) edit swaps the list: the other domain now works' f_ok http://other.test/feed PUB
check '(c) edit swaps the list: the first domain is now refused' f_denied_by 'not on the egress allowlist' http://public.test/feed
set_cfg <<YAML
network:
  egress_allowlist:
    enabled: false
    domains: [other.test]
YAML
check '(c) allowlist off again: public.test works' f_ok http://public.test/feed PUB
check '(c) allowlist off again: other.test works' f_ok http://other.test/feed PUB
check '(c) the proxy was never restarted (same start time, same container)' [ "$(docker inspect -f '{{.State.StartedAt}}' "$proxy_id")" = "$proxy_started" ]

# ── (d) the one private-endpoint exception ────────────────────────────────

set_cfg <<YAML
llm:
  providers:
    compatible:
      allow_private_endpoint: "$priv_ip:11434"
YAML
check '(d) exception by IP: that exact host and port works' chk_exc_ip_works
check '(d) exception by IP: the same IP on another port is refused' chk_exc_ip_other_port
check '(d) exception by IP: a neighbour IP is refused (its range stays closed)' chk_exc_neighbour
set_cfg <<YAML
llm:
  providers:
    compatible:
      allow_private_endpoint: "fixture-priv:11434"
YAML
check '(d) exception by name: that exact host and port works' chk_exc_name_works
check '(d) exception by name: the same host on another port is refused' chk_exc_name_other_port
check '(d) exception by name: dotted, upper-case and mixed spellings of the host are refused on every other port' chk_exc_spellings_refused
check '(d) exception by name: those spellings work on the configured port' chk_exc_spellings_work
check '(d) exception by name: a neighbour host, and another name for the same IP, are refused' chk_exc_name_neighbour
check '(d) the exception does not open private ranges for other names' chk_deny_all
set_cfg <<YAML
network:
  egress_allowlist:
    enabled: true
    domains: [public.test]
llm:
  providers:
    compatible:
      allow_private_endpoint: "fixture-priv:11434"
YAML
check '(d) with the allowlist on, the named endpoint still works' chk_exc_name_works
chk_exc_neighbour_listed() { f_denied http://fixture-priv2:11434/feed && f_denied http://fixture-priv2/feed && f_denied http://private.test/feed; }
check '(d) with the allowlist on, other private hosts are refused' chk_exc_neighbour_listed
cfg_plain
check '(d) removing the exception closes it again' f_denied_by 'only ports 80 and 443' http://fixture-priv:11434/feed

# ── (g) a reload never broadens the policy by accident ────────────────────

set_cfg <<YAML
network:
  egress_allowlist:
    enabled: true
    domains: [public.test]
llm:
  providers:
    compatible:
      allow_private_endpoint: "fixture-priv:11434"
YAML
allowlist_holds() { f_ok http://public.test/feed PUB && chk_allowlist_other_refused && chk_exc_name_works; }
check '(g) baseline: allowlist on, one listed domain, one exception' allowlist_holds
# bad_write LABEL: run the function that damages the config, then wait until the
# proxy has looked at it (one new "unchanged" warning, no new load) and check
# the policy did not move.
bad_write() { # LABEL FUNCTION
  local before_w before_l
  before_w=$(policy_unchanged_count)
  before_l=$(policy_loads)
  "$2"
  poll 30 bash -c '[ "$(docker logs "$0" 2>&1 | grep -c "egress policy unchanged")" -gt "$1" ]' "$proxy_id" "$before_w" || { last='the proxy did not report the bad file'; return 1; }
  [ "$(policy_loads)" -eq "$before_l" ] || { last='the proxy loaded a new policy from a bad file'; return 1; }
  allowlist_holds
}
# good_again: put the good file back. A bad file that could not even be read
# leaves the proxy's view of the content unchanged, so there is no reload to wait
# for; give it two polls, then the policy must still be the good one.
good_again() {
  { cat "$scratch/base.yaml"; printf 'network:\n  egress_allowlist:\n    enabled: true\n    domains: [public.test]\nllm:\n  providers:\n    compatible:\n      allow_private_endpoint: "fixture-priv:11434"\n'; } >"$scratch/config/.new" &&
    chmod 0644 "$scratch/config/.new" && mv -f "$scratch/config/.new" "$TT_CONFIG" || return 1
  sleep 3
  poll 10 allowlist_holds # tightening back to the good file applies after about 2 s
}
w_delete() { rm -f "$TT_CONFIG"; }
w_truncate() { : >"$TT_CONFIG"; }
w_partial() { cp "$scratch/base.yaml" "$TT_CONFIG"; } # valid, but says nothing about the allowlist
w_invalid() { { cat "$scratch/base.yaml"; printf 'network:\n  egress_allowlist:\n    enabled: false\nno_such_setting: true\n'; } >"$TT_CONFIG"; }
w_badvalue() { { cat "$scratch/base.yaml"; printf 'network:\n  egress_allowlist:\n    enabled: false\nllm:\n  providers:\n    compatible:\n      allow_private_endpoint: "no port here"\n'; } >"$TT_CONFIG"; }
w_notyaml() { printf 'network: [unclosed\n  egress_allowlist: {enabled: false\n' >"$TT_CONFIG"; }
w_huge() { { printf 'network:\n  egress_allowlist:\n    enabled: false\n'; head -c 2200000 /dev/zero | tr '\0' '#'; printf '\n'; } >"$TT_CONFIG"; }
for pair in \
  'the file is deleted:w_delete' 'the file is truncated to nothing:w_truncate' 'a valid but partial file (no allowlist section) is written:w_partial' \
  'a file with an unknown setting (the app refuses it) that turns the allowlist off:w_invalid' 'a file with an invalid private-endpoint value:w_badvalue' \
  'a file that is not YAML:w_notyaml' 'a 2 MiB file:w_huge'; do
  check "(g) $(printf '%s' "${pair%%:*}"): the last accepted policy stays (allowlist on, exception intact)" bad_write "${pair%%:*}" "${pair##*:}"
  rm -f "$TT_CONFIG"
  check '(g) a good file is accepted again afterwards' good_again
done
# The oversized write is raced against the proxy's reading: it must hold every time.
for n in 1 2 3 4 5; do
  check "(g) a 2 MiB file written in place, repeat $n of 5: the last accepted policy stays" bad_write 'a 2 MiB file' w_huge
  rm -f "$TT_CONFIG"
  check '(g) a good file is accepted again afterwards' good_again
done
# A large, valid file written slowly in place, with the allowlist switched off
# half way through its bytes: every prefix that ends after that point is itself a
# valid, permissive file, so a proxy that judged a file while it was still being
# written would open up. This one must wait until the file stops changing.
w_slow() {
  local i
  : >"$TT_CONFIG"
  cat "$scratch/base.yaml" >>"$TT_CONFIG"
  for i in 1 2 3 4 5 6 7 8 9 10; do
    if [ "$i" -eq 5 ]; then printf 'network:\n  egress_allowlist:\n    enabled: false\n' >>"$TT_CONFIG"; fi
    head -c 80000 /dev/zero | tr '\0' '#' | fold -w 100 >>"$TT_CONFIG"
    printf '\n' >>"$TT_CONFIG"
    sleep 0.4
  done
}
slow_write_never_permissive() {
  local samples=0 wpid
  w_slow &
  wpid=$!
  bg_pids+=("$wpid")
  while kill -0 "$wpid" 2>/dev/null; do
    last=$(fetch http://other.test/feed)
    samples=$((samples + 1))
    if ! [[ $last == ERR* && $last == *'not on the egress allowlist'* ]]; then
      wait "$wpid"
      last="after $samples looks, during the write: $last"
      return 1
    fi
  done
  wait "$wpid"
  [ "$samples" -ge 5 ] || { last="only $samples looks during the write"; return 1; }
  poll 40 f_ok http://other.test/feed PUB || { last="the finished file was never applied: $last"; return 1; }
  last="$samples looks during the write, all refused; then the finished file applied"
}
check '(g) a ~800 KB valid file written slowly in place, allowlist turned off half way: the policy is never permissive until the file is complete, then it applies (after the loosening hold)' slow_write_never_permissive
rm -f "$TT_CONFIG"
check '(g) a good file is accepted again afterwards' good_again

# Recovery: after bad files the proxy still follows a good edit.
w_partial
sleep 2
f_recovered() { f_ok http://other.test/feed PUB && chk_allowlist_listed_ok_not; }
chk_allowlist_listed_ok_not() { f_denied_by 'not on the egress allowlist' http://public.test/feed; }
set_cfg <<YAML
network:
  egress_allowlist:
    enabled: true
    domains: [other.test]
YAML
check '(g) after a bad file, a good edit still takes effect (the allowlist now lists other.test only)' f_recovered
cfg_plain

# ── (g) startup with no valid policy ──────────────────────────────────────

# Throwaway proxies of the real image on the stack's egress network, each with
# a config directory that is wrong in one way. They must refuse everything, say
# why, and pick up a good file when it appears.
proxy_image="$project-smokescreen:local"
np_run() { # NAME DIR [IMAGE [DOCKER-CREATE-ARG...]]
  local name=$1 dir=$2 image=${3:-$proxy_image}
  shift $(($# < 3 ? $# : 3))
  adhoc+=("$name")
  docker create --name "$name" --network "${project}_egress" --network-alias "$name" --dns "$pub_ip" \
    --user 65532:65532 --read-only --cap-drop ALL --security-opt no-new-privileges:true -v "$dir:/config:ro" "$@" \
    "$image" --listen 0.0.0.0:4750 --config /config/threattracker.yaml >/dev/null 2>&1 &&
    docker network connect "${project}_pub" "$name" >/dev/null 2>&1 &&
    docker start "$name" >/dev/null 2>&1
}
np_fetch() { docker exec -e "HTTP_PROXY=http://$1:4750" -e "HTTPS_PROXY=http://$1:4750" "$worker_id" /threattracker egress-fetch "$2" 2>&1; }
np_refuses() { # NAME
  last=$(np_fetch "$1" http://public.test/feed)
  [[ $last == ERR* && $last == *'egress policy is not loaded'* ]]
}
np_serves() { last=$(np_fetch "$1" http://public.test/feed); [[ $last == OK* && $last == *PUB* ]]; }
mkdir -p "$scratch/np-missing" "$scratch/np-invalid" "$scratch/np-empty" "$scratch/np-partial"
chmod 0755 "$scratch/np-missing" "$scratch/np-invalid" "$scratch/np-empty" "$scratch/np-partial"
printf 'no_such_setting: true\n' >"$scratch/np-invalid/threattracker.yaml"
: >"$scratch/np-empty/threattracker.yaml"
cp "$scratch/base.yaml" "$scratch/np-partial/threattracker.yaml"
chmod 0644 "$scratch/np-invalid/threattracker.yaml" "$scratch/np-empty/threattracker.yaml" "$scratch/np-partial/threattracker.yaml"
for kind in missing invalid empty; do
  name="$project-np-$kind"
  if np_run "$name" "$scratch/np-$kind"; then
    poll 20 bash -c 'docker logs "$0" 2>&1 | grep -q "egress proxy started"' "$name"
    sleep 2
    check "(g) startup with a $kind configuration file: every request is refused as \"policy is not loaded\"" np_refuses "$name"
  else
    fail "(g) start a throwaway proxy with a $kind configuration file"
  fi
done
# A good file appearing later is picked up, so the refusal above was the policy gate.
{ cat "$scratch/base.yaml"; printf 'network:\n  egress_allowlist:\n    enabled: false\n'; } >"$scratch/np-invalid/.new" && chmod 0644 "$scratch/np-invalid/.new" && mv "$scratch/np-invalid/.new" "$scratch/np-invalid/threattracker.yaml"
check '(g) startup control: the same proxy serves once a valid file appears' poll 30 np_serves "$project-np-invalid"
# A valid but partial file at startup is a valid policy (the defaults), as the app reads it.
if np_run "$project-np-partial" "$scratch/np-partial"; then
  poll 40 bash -c 'docker logs "$0" 2>&1 | grep -q "egress policy loaded"' "$project-np-partial"
  check '(g) startup with a valid partial file: it is the defaults, so a public fetch works' np_serves "$project-np-partial"
else
  fail '(g) start a throwaway proxy with a partial configuration file'
fi
for n in missing invalid empty partial; do docker rm -f "$project-np-$n" >/dev/null 2>&1; done

# A config file that turns into a symlink to an endless device, or a FIFO, while
# a policy is live: the proxy must neither hang nor run out of memory (the stack's
# own services read the same file, so this runs on a throwaway proxy with its own
# directory), and the last policy stays.
mkdir -p "$scratch/np-live"
chmod 0755 "$scratch/np-live"
live_cfg() { { cat "$scratch/base.yaml"; printf 'network:\n  egress_allowlist:\n    enabled: true\n    domains: [public.test]\n'; } >"$scratch/np-live/.new" && chmod 0644 "$scratch/np-live/.new" && mv -f "$scratch/np-live/.new" "$scratch/np-live/threattracker.yaml"; }
np_live_holds() {
  np_serves "$1" || return 1
  last=$(np_fetch "$1" http://other.test/feed)
  [[ $last == ERR* && $last == *'not on the egress allowlist'* ]]
}
live_swap() { # NAME KIND
  local before
  live_cfg # the good file back first (the proxy warns once per kind of problem)
  sleep 3
  before=$(docker logs "$1" 2>&1 | grep -c 'egress policy unchanged')
  rm -f "$scratch/np-live/threattracker.yaml"
  case $2 in
    symlink) ln -s /dev/zero "$scratch/np-live/threattracker.yaml" ;;
    fifo) mkfifo "$scratch/np-live/threattracker.yaml" ;;
  esac
  poll 15 bash -c '[ "$(docker logs "$0" 2>&1 | grep -c "egress policy unchanged")" -gt "$1" ]' "$1" "$before" || { last='the proxy did not report the bad file'; return 1; }
  [ "$(docker inspect -f '{{.State.Running}} {{.State.OOMKilled}}' "$1")" = 'true false' ] || { last='the proxy stopped'; return 1; }
  np_live_holds "$1"
}
live_cfg
if np_run "$project-np-live" "$scratch/np-live"; then
  poll 40 bash -c 'docker logs "$0" 2>&1 | grep -q "egress policy loaded"' "$project-np-live"
  check '(g) live proxy on a valid file: allowlist on, one listed domain' np_live_holds "$project-np-live"
  check '(g) the file is replaced by a symlink to /dev/zero: refused, the last policy stays, the proxy neither hangs nor runs out of memory' live_swap "$project-np-live" symlink
  check '(g) the file is replaced by a FIFO: refused, the last policy stays' live_swap "$project-np-live" fifo
  rm -f "$scratch/np-live/threattracker.yaml"
  docker rm -f "$project-np-live" >/dev/null 2>&1
else
  fail '(g) start a throwaway proxy with a valid file'
fi

# A checker that fails once on a restrictive update (a test build of the real
# proxy: the first validation of a file that turns the allowlist on fails as if
# the checker had crashed). The update must still take effect on a later poll,
# with no further edit.
if build_proxy flakycheck; then
  pass 'build the proxy with a checker that fails once'
else
  fail 'build the proxy with a checker that fails once'
  redact <"$scratch/nb-flakycheck.log" | tail -n 10
fi
mkdir -p "$scratch/np-flaky"
chmod 0755 "$scratch/np-flaky"
flaky_cfg() { # YAML on stdin
  { cat "$scratch/base.yaml"; cat; } >"$scratch/np-flaky/.new" && chmod 0644 "$scratch/np-flaky/.new" && mv -f "$scratch/np-flaky/.new" "$scratch/np-flaky/threattracker.yaml"
}
flaky_open() { flaky_cfg <<YAML; }
network:
  egress_allowlist:
    enabled: false
YAML
flaky_restrict() { flaky_cfg <<YAML; }
network:
  egress_allowlist:
    enabled: true
    domains: [public.test]
YAML
np_other_serves() { last=$(np_fetch "$1" http://other.test/feed); [[ $last == OK* && $last == *PUB* ]]; }
np_restricted() {
  np_serves "$1" || return 1
  last=$(np_fetch "$1" http://other.test/feed)
  [[ $last == ERR* && $last == *'not on the egress allowlist'* ]]
}
checker_failed() { grep -q 'injected checker failure' < <(docker logs "$1" 2>&1); }
# flaky_run NAME IMAGE: start on a permissive file, then ask for a restrictive one.
flaky_run() {
  flaky_open
  np_run "$1" "$scratch/np-flaky" "$2" || { last='could not start the throwaway proxy'; return 1; }
  poll 40 bash -c 'docker logs "$0" 2>&1 | grep -q "egress policy loaded"' "$1" || { last='no policy loaded at start'; return 1; }
  np_other_serves "$1" || { last="not permissive at the start: $last"; return 1; }
  flaky_restrict
  poll 20 checker_failed "$1" || { last='the injected checker failure never happened'; return 1; }
}
flaky_applies_later() {
  flaky_run "$project-np-flaky" "$project-smokescreen-flakycheck:local" || return 1
  poll 20 np_restricted "$project-np-flaky" || { last="the restrictive update was never applied after the failed check: $last"; return 1; }
  last='one injected checker failure; the same file applied on a later poll with no further edit'
}
check '(g) the checker fails once on a restrictive update: the update still applies on a later poll, without another edit' flaky_applies_later
docker rm -f "$project-np-flaky" >/dev/null 2>&1

# A REAL checker that is killed once (the real proxy; ttconfigcheck built with
# the killonce test tag, which kills itself the first time it sees a file that
# turns the allowlist on). A kill is not the application refusing the file: the
# update must apply on a later poll, with no further edit. (The hook-based test
# above stays: it covers a failure inside the proxy.)
if build_proxy killcheck "" killonce; then
  pass 'build the real proxy with a checker that kills itself once'
else
  fail 'build the real proxy with a checker that kills itself once'
  redact <"$scratch/nb-killcheck.log" | tail -n 10
fi
# The real proxy logs "could not run or finish"; the variant that takes every failure for a verdict logs "refused by".
checker_killed() { grep -qE 'validator could not run or finish|refused by the application' < <(docker logs "$1" 2>&1); }
kill_run() { # NAME IMAGE
  flaky_open
  np_run "$1" "$scratch/np-flaky" "$2" --tmpfs /tmp:rw,noexec,nosuid,size=1m,mode=1777 || { last='could not start the throwaway proxy'; return 1; }
  poll 40 bash -c 'docker logs "$0" 2>&1 | grep -q "egress policy loaded"' "$1" || { last='no policy loaded at start'; return 1; }
  np_other_serves "$1" || { last="not permissive at the start: $last"; return 1; }
  flaky_restrict
  poll 20 checker_killed "$1" || { last='the real checker was never killed'; return 1; }
}
kill_applies_later() {
  kill_run "$project-np-kill" "$project-smokescreen-killcheck:local" || return 1
  poll 20 np_restricted "$project-np-kill" || { last="the restrictive update was never applied after the checker was killed: $last"; return 1; }
  last='the real checker was killed once; the same file applied on a later poll with no further edit'
}
check '(g) the REAL checker is killed once during a restrictive update: the update still applies on a later poll, without another edit' kill_applies_later
docker rm -f "$project-np-kill" >/dev/null 2>&1

# Policies that permit more wait; policies that permit less do not (design: an
# in-place hand edit cannot be told from one paused mid-file).
mkdir -p "$scratch/np-hold"
chmod 0755 "$scratch/np-hold"
hold_file="$scratch/np-hold/threattracker.yaml"
hold_cfg() { # YAML on stdin, replaced atomically
  { cat "$scratch/base.yaml"; cat; } >"$scratch/np-hold/.new" && chmod 0644 "$scratch/np-hold/.new" && mv -f "$scratch/np-hold/.new" "$hold_file"
}
hold_on() { hold_cfg <<YAML; }
network:
  egress_allowlist:
    enabled: true
    domains: [public.test]
YAML
hold_off() { hold_cfg <<YAML; }
network:
  egress_allowlist:
    enabled: false
YAML
hold_swap_domain() { hold_cfg <<YAML; }
network:
  egress_allowlist:
    enabled: true
    domains: [other.test]
YAML
other_refused() { last=$(np_fetch "$1" http://other.test/feed); [[ $last == ERR* && $last == *'not on the egress allowlist'* ]]; }
hold_start() { # NAME IMAGE: a proxy on "allowlist on, public.test only"
  hold_on
  np_run "$1" "$scratch/np-hold" "$2" || { last='could not start the throwaway proxy'; return 1; }
  poll 40 bash -c 'docker logs "$0" 2>&1 | grep -q "egress policy loaded"' "$1" || { last='no policy loaded at start'; return 1; }
  other_refused "$1" || { last="not restricted at the start: $last"; return 1; }
}
# An in-place edit: a valid, permissive prefix (allowlist off), a 4 s pause, then
# the rest of the file (an unknown setting, so the finished file is invalid).
w_paused() {
  : >"$hold_file"
  cat "$scratch/base.yaml" >>"$hold_file"
  printf 'network:\n  egress_allowlist:\n    enabled: false\n' >>"$hold_file"
  sleep 4
  printf 'no_such_setting: true\n' >>"$hold_file"
}
# paused_looks NAME: run the paused writer and look at the policy for 9 s, from
# the first byte to five seconds after the writer finished. Sets $seen_open when a look
# saw the unlisted domain served.
paused_looks() {
  local wpid start samples=0
  seen_open=0
  w_paused &
  wpid=$!
  bg_pids+=("$wpid")
  start=$(date +%s)
  while [ $(($(date +%s) - start)) -lt 9 ]; do
    samples=$((samples + 1))
    if np_other_serves "$1"; then seen_open=1; break; fi
  done
  wait "$wpid"
  last="$samples looks; unlisted domain served: $seen_open"
}
paused_writer_never_loosens() {
  hold_start "$project-np-hold" "$proxy_image" || return 1
  paused_looks "$project-np-hold"
  [ "$seen_open" -eq 0 ] && [ "${last%% *}" -ge 5 ] || return 1
  poll 30 bash -c 'docker logs "$0" 2>&1 | grep -q "egress policy unchanged"' "$project-np-hold" || { last='the finished (invalid) file was never reported'; return 1; }
  other_refused "$project-np-hold" || { last="after the finished file: $last"; return 1; }
  last='the paused valid-but-permissive prefix was never applied; the finished invalid file was rejected'
}
check '(g) an in-place edit paused 4 s after a valid permissive prefix (allowlist off) does NOT loosen the policy, and the finished invalid file is rejected' paused_writer_never_loosens
docker rm -f "$project-np-hold" >/dev/null 2>&1
# applies_after NAME PREDICATE MIN MAX: seconds until PREDICATE holds, which must lie in MIN..MAX.
applies_after() {
  local t0 dt name=$1 pred=$2
  t0=$(date +%s)
  until "$pred" "$name"; do
    dt=$(($(date +%s) - t0))
    [ "$dt" -le 25 ] || { last="never applied within 25 s: $last"; return 1; }
  done
  dt=$(($(date +%s) - t0))
  last="applied after about $dt s"
  [ "$dt" -ge "$3" ] && [ "$dt" -le "$4" ]
}
hold_timings() {
  hold_start "$project-np-hold" "$proxy_image" || return 1
  hold_off # a deliberate loosening edit (atomic): applies after the hold, about 10 s
  applies_after "$project-np-hold" np_other_serves 8 16 || { last="loosening: $last"; return 1; }
  hold_on # a tightening edit: applies within about 3 s
  applies_after "$project-np-hold" other_refused 0 4 || { last="tightening: $last"; return 1; }
  hold_swap_domain # one domain removed and another added: a mix counts as loosening
  applies_after "$project-np-hold" np_other_serves 8 16 || { last="mixed change: $last"; return 1; }
  last='loosening applied after the hold, tightening within about 3 s, a mixed change waited like a loosening'
}
check '(g) a deliberate loosening edit applies after about 10 s, a tightening edit within about 3 s, and a mixed edit waits like a loosening' hold_timings
docker rm -f "$project-np-hold" >/dev/null 2>&1
# Startup is a loosening too (the proxy starts by refusing everything). A proxy
# started on a valid permissive prefix of an in-place edit, whose writer pauses
# 4 s and then finishes the file with an unknown setting, must never serve; and a
# normally started proxy serves only after the hold.
start_prefix() { # the valid, permissive prefix (allowlist off) of an in-place edit
  : >"$hold_file"
  cat "$scratch/base.yaml" >>"$hold_file"
  printf 'network:\n  egress_allowlist:\n    enabled: false\n' >>"$hold_file"
}
paused_start_looks() { # NAME [IMAGE]: sets $seen_open when a look in the first 9 s saw a fetch served
  local wpid start samples=0
  seen_open=0
  start_prefix
  np_run "$1" "$scratch/np-hold" "${2:-$proxy_image}" || { last='could not start the throwaway proxy'; return 1; }
  { sleep 4; printf 'no_such_setting: true\n' >>"$hold_file"; } &
  wpid=$!
  bg_pids+=("$wpid")
  start=$(date +%s)
  while [ $(($(date +%s) - start)) -lt 9 ]; do
    samples=$((samples + 1))
    if np_serves "$1"; then seen_open=1; break; fi
  done
  wait "$wpid"
  last="$samples looks; served: $seen_open"
}
paused_start_never_loads() {
  paused_start_looks "$project-np-start" || return 1
  [ "$seen_open" -eq 0 ] && [ "${last%% *}" -ge 5 ] || return 1
  poll 30 bash -c 'docker logs "$0" 2>&1 | grep -q "egress policy unchanged"' "$project-np-start" || { last='the finished (invalid) file was never reported'; return 1; }
  np_refuses "$project-np-start" || return 1
  [ "$(docker logs "$project-np-start" 2>&1 | grep -c 'egress policy loaded')" -eq 0 ] || { last='a policy was loaded'; return 1; }
  last='the paused valid prefix was never loaded at startup; the finished invalid file was rejected'
}
check '(g) a proxy started on a valid permissive prefix whose writer pauses 4 s never loads the prefix, and the finished invalid file is rejected' paused_start_never_loads
docker rm -f "$project-np-start" >/dev/null 2>&1
normal_start_waits() {
  hold_off
  np_run "$project-np-start" "$scratch/np-hold" "$proxy_image" || { last='could not start the throwaway proxy'; return 1; }
  np_refuses "$project-np-start" || { last="served at once: $last"; return 1; }
  applies_after "$project-np-start" np_serves 5 16
}
check '(g) a proxy started on a valid file refuses everything and loads that policy after about 10 s' normal_start_waits
docker rm -f "$project-np-start" >/dev/null 2>&1

# ── (e) web has no egress ─────────────────────────────────────────────────

web_networks=$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$web_id" | tr ' ' '\n' | grep . | sed "s/^${project}_//" | sort | tr '\n' ' ')
check '(e) web is attached to the frontend and backend networks only' [ "$web_networks" = 'backend frontend ' ]
dial() { last=$(docker exec "$1" /threattracker egress-dial "$2" 2>&1); [[ $last == DIAL-OK* ]]; }
cant_dial() { ! dial "$@"; }
check '(e) positive control: the worker can reach the proxy' dial "$worker_id" egress-proxy:4750
check '(e) web cannot reach the proxy by name' cant_dial "$web_id" egress-proxy:4750
check '(e) web cannot reach a public address (no NAT out of the frontend network)' cant_dial "$web_id" 1.1.1.1:443
check '(e) the worker cannot reach the public fixture directly (no direct route out)' cant_dial "$worker_id" "$pub_ip:80"
# By IP, on every address the proxy has, on every runtime. Native Linux Docker
# isolates bridge networks from each other; OrbStack and Docker Desktop route
# between them, and there the proxy's own listener (egress address only, peers
# limited to that network) is what keeps web out. "Reached" means web got a
# fetch served through it: a connection that is accepted and dropped is not a
# proxy. A fetch that succeeds fails the suite on every runtime; nothing is skipped.
web_via() { docker exec -e "HTTP_PROXY=http://$1:4750" -e "HTTPS_PROXY=http://$1:4750" "$web_id" /threattracker egress-fetch http://public.test/feed 2>&1; }
web_uses_proxy() { last=$(web_via "$1"); [[ $last == OK* && $last == *PUB* ]]; }
web_ip_checks() {
  local ip bad=0
  for ip in $(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}' "$proxy_id"); do
    if web_uses_proxy "${ip#*=}"; then bad=1; printf 'web used the proxy at %s:4750\n' "$ip" >>"$scratch/web.out"; fi
  done
  [ "$bad" -eq 0 ] || { last=$(head -c 300 "$scratch/web.out"); rm -f "$scratch/web.out"; return 1; }
}
check '(e) web cannot use the proxy on any of its addresses (egress, internet, test networks)' web_ip_checks
# The fixtures are test containers on extra bridges. A runtime that routes
# between bridges (OrbStack, Docker Desktop) lets any container dial any other,
# whatever the product does; native Linux Docker must not.
runtime=$(docker info --format '{{.OperatingSystem}}' 2>/dev/null)
web_fixture_checks() {
  local ip port bad=0
  for ip in "$pub_ip" "$priv_ip" "$priv2_ip"; do
    for port in 80 8080 11434; do
      if dial "$web_id" "$ip:$port"; then bad=1; printf 'web reached a fixture at %s:%s\n' "$ip" "$port" >>"$scratch/web.out"; fi
    done
  done
  [ "$bad" -eq 0 ] || { last=$(head -c 300 "$scratch/web.out"); rm -f "$scratch/web.out"; return 1; }
}
case $runtime in
  *OrbStack* | *'Docker Desktop'*)
    printf 'NOTE runtime "%s" routes between bridge networks: web can dial other containers by IP on other bridges (here, the test fixtures), whatever the product does. It still cannot reach the internet (the frontend network has no NAT, checked above with 1.1.1.1) or the proxy (its source filter, checked above on every proxy address). The hard check that web cannot dial a fixture runs on runtimes that isolate bridges (native Linux Docker). See the README egress section.\n' "$runtime" ;;
  *) check '(e) web cannot dial any fixture by IP address' web_fixture_checks ;;
esac
last=$(docker exec "$web_id" /threattracker egress-fetch http://public.test/feed 2>&1)
check '(e) the client in web fails closed (no proxy settings)' bash -c '[[ $0 == "ERR"*"no proxy configured"* ]]' "$last"

# ── (f) the client fails closed without proxy settings ────────────────────

noproxy=(-e HTTP_PROXY= -e HTTPS_PROXY= -e http_proxy= -e https_proxy=)
f_closed() { last=$(docker exec "${noproxy[@]}" "$worker_id" /threattracker egress-fetch http://public.test/feed 2>&1); [[ $last == ERR*'no proxy configured'* ]]; }
f_closed_half() { last=$(docker exec -e HTTPS_PROXY= -e https_proxy= "$worker_id" /threattracker egress-fetch http://public.test/feed 2>&1); [[ $last == ERR*'no proxy configured'* ]]; }
f_ignores_no_proxy() { last=$(docker exec -e NO_PROXY=public.test -e no_proxy=public.test "$worker_id" /threattracker egress-fetch http://public.test/feed 2>&1); [[ $last == OK*PUB* ]]; }
check '(f) without any proxy setting the worker client fails closed' f_closed
check '(f) with only one of the two proxy settings it still fails closed' f_closed_half
check '(f) NO_PROXY does not make it dial directly (it still goes through the proxy)' f_ignores_no_proxy

# ── (b, slow) the 30 second timeout ───────────────────────────────────────

wait "$timeout_pid" 2>/dev/null
timeout_secs=$(sed -n 's/^ERR after=\([0-9]*\)s.*/\1/p' "$scratch/timeout.out")
last=$(cat "$scratch/timeout.out")
check '(b) a response that never ends is cut off after about 30 seconds' bash -c '[[ $0 == "ERR"* && -n $1 && $1 -ge 28 && $1 -le 45 ]]' "$last" "$timeout_secs"

# ── Negative proofs ───────────────────────────────────────────────────────

echo "negative proofs: building deliberately broken variants"
if build_proxy brokenip && build_proxy brokendecide && build_proxy brokencanon && build_proxy brokenreload &&
  build_proxy brokenstable && build_proxy brokenretry "brokenretry flakycheck" &&
  docker build -q --build-arg GO_TAGS="e2e brokenclient" -t "$project-brokenclient:local" "$repo_root" >"$scratch/nb-client.log" 2>&1; then
  pass 'build the broken variants (no IP filter, no policy decider, no host canonicalization, replace-on-bad-file, no stability check, no retry, client without limits)'
else
  fail 'build the broken variants'
  for f in "$scratch"/nb-*.log; do redact <"$f" | tail -n 10; done
  exit 1
fi
swap_proxy() { # IMAGE
  export TT_E2E_PROXY_IMAGE=$1
  "${compose[@]}" up -d --no-deps --force-recreate egress-proxy >"$scratch/swap.log" 2>&1 || return 1
  proxy_id=$(cid egress-proxy)
  poll 30 bash -c '[ "$(docker inspect -f "{{if .State.Health}}{{.State.Health.Status}}{{end}}" "$0")" = healthy ]' "$proxy_id" || return 1
  poll 40 bash -c 'docker logs "$0" 2>&1 | grep -q "egress policy loaded"' "$proxy_id"
}
cfg_allow_exc() {
  set_cfg <<YAML
network:
  egress_allowlist:
    enabled: true
    domains: [public.test]
llm:
  providers:
    compatible:
      allow_private_endpoint: "fixture-priv:11434"
YAML
}

# Proxy without IP filtering: the private fetches must now SUCCEED with the private content.
if swap_proxy "$project-smokescreen-brokenip:local"; then
  pass 'proxy without IP filtering is running'
  expect_leak 'a private fixture is fetched (proxy without IP filter)' leak_priv
  expect_leak 'a redirect to a private host is followed (proxy without IP filter)' leak_redirect
  expect_leak 'DNS rebinding reaches the private host (proxy without IP filter)' leak_rebind
  expect_leak 'a name with only an IPv6 unique-local record is connected to (proxy without IP filter)' leak_v6_dns
else
  fail 'proxy without IP filtering is running'
fi

# Proxy that decides nothing: ports, allowlist, suffix tricks and the exception's scope must leak.
if swap_proxy "$project-smokescreen-brokendecide:local"; then
  pass 'proxy without a policy decider is running'
  cfg_allow_exc
  expect_leak 'a port other than 80/443 is fetched (proxy without decider)' leak_port
  expect_leak 'a domain that is not listed is fetched (proxy without decider)' leak_allowlist
  expect_leak 'a look-alike of a listed domain is fetched (proxy without decider)' leak_suffix
  expect_leak 'the exception host is fetched on another port (proxy without decider)' leak_exc_port
else
  fail 'proxy without a policy decider is running'
fi

# Proxy without host canonicalization: the dotted spelling gets the exemption on port 80.
if swap_proxy "$project-smokescreen-brokencanon:local"; then
  pass 'proxy without host canonicalization is running'
  cfg_exc_only
  expect_leak 'the exception host, spelled with a trailing dot, is fetched on port 80 (proxy without canonicalization)' leak_exc_dotted
else
  fail 'proxy without host canonicalization is running'
fi

# Proxy that replaces its policy with the defaults on a bad file.
if swap_proxy "$project-smokescreen-brokenreload:local"; then
  pass 'proxy that replaces its policy on a bad file is running'
  cfg_allow_exc
  leak_after() { # FUNCTION: damage the file, then the unlisted domain must work (the allowlist is gone)
    "$1"
    poll 10 leak_allowlist
  }
  expect_leak 'deleting the file switches the allowlist off (proxy that replaces on a bad file)' leak_after w_delete
  cfg_allow_exc
  expect_leak 'truncating the file switches the allowlist off (proxy that replaces on a bad file)' leak_after w_truncate
  cfg_allow_exc
  expect_leak 'a valid partial file switches the allowlist off (proxy that replaces on a bad file)' leak_after w_partial
  cfg_allow_exc
  expect_leak 'a file the app refuses switches the allowlist off (proxy that replaces on a bad file)' leak_after w_invalid
  # And at startup with no file at all.
  if np_run "$project-np-broken" "$scratch/np-missing" "$project-smokescreen-brokenreload:local"; then
    poll 40 bash -c 'docker logs "$0" 2>&1 | grep -q "egress policy loaded"' "$project-np-broken"
    expect_leak 'startup with no file serves requests (proxy that replaces on a bad file)' np_serves "$project-np-broken"
    docker rm -f "$project-np-broken" >/dev/null 2>&1
  else
    fail 'start a throwaway broken-reload proxy'
  fi
else
  fail 'proxy that replaces its policy on a bad file is running'
fi

# Proxy that judges a file while it is still being written. (The file left by
# the previous section may be invalid; a proxy that starts fresh needs a good one.)
cfg_plain
if swap_proxy "$project-smokescreen-brokenstable:local"; then
  pass 'proxy without a stability check is running'
  cfg_allow_exc
  leak_slow_write() { # the slow in-place write: some look during it must get the unlisted domain
    local wpid
    w_slow &
    wpid=$!
    bg_pids+=("$wpid")
    while kill -0 "$wpid" 2>/dev/null; do
      last=$(fetch http://other.test/feed)
      if [[ $last == OK* && $last == *PUB* ]]; then wait "$wpid"; return 0; fi
    done
    wait "$wpid"
    return 1
  }
  expect_leak 'a half-written file switches the allowlist off (proxy that judges a file while it is being written)' leak_slow_write
else
  fail 'proxy without a stability check is running'
fi

# Proxy that remembers a file's content before it is accepted: one failed check is final.
flaky_never_applies() {
  flaky_run "$project-np-flaky" "$project-smokescreen-brokenretry:local" || return 1
  sleep 8
  np_other_serves "$project-np-flaky"
}
expect_leak 'a restrictive update is never applied after one failed check (proxy that remembers failed attempts)' flaky_never_applies
docker rm -f "$project-np-flaky" >/dev/null 2>&1

# Proxy that applies a policy permitting more as soon as it is stable on two looks.
if build_proxy brokenloosen; then
  leak_paused() {
    hold_start "$project-np-hold" "$project-smokescreen-brokenloosen:local" || return 1
    paused_looks "$project-np-hold"
    [ "$seen_open" -eq 1 ]
  }
  expect_leak 'a paused in-place edit with a permissive prefix loosens the policy (proxy that applies loosening after two polls)' leak_paused
  docker rm -f "$project-np-hold" >/dev/null 2>&1
  leak_paused_start() {
    paused_start_looks "$project-np-start" "$project-smokescreen-brokenloosen:local"
    [ "$seen_open" -eq 1 ]
  }
  expect_leak 'a proxy started on a paused permissive prefix loads it (proxy with no hold at startup)' leak_paused_start
  docker rm -f "$project-np-start" >/dev/null 2>&1
else
  fail 'build the proxy that applies loosening after two polls'
fi

# Proxy that treats every checker failure (here: a kill) as a verdict on the file.
if build_proxy brokenexitkill brokenexit killonce; then
  exit_never_applies() {
    kill_run "$project-np-kill" "$project-smokescreen-brokenexitkill:local" || return 1
    sleep 8
    np_other_serves "$project-np-kill"
  }
  expect_leak 'a restrictive update is never applied after the real checker is killed once (proxy that treats every checker failure as a refusal)' exit_never_applies
  docker rm -f "$project-np-kill" >/dev/null 2>&1
else
  fail 'build the proxy that treats every checker failure as a refusal'
fi

# Back to the real proxy (from a good file, so it can load a policy), then prove the real one again on the same configuration.
unset TT_E2E_PROXY_IMAGE
cfg_plain
if swap_proxy "$project-smokescreen:local"; then
  pass 'the real proxy is back'
  cfg_allow_exc
  check 'same configuration, real proxy: a port other than 80/443 is refused' chk_port_refused
  check 'same configuration, real proxy: a domain that is not listed is refused' chk_allowlist_other_refused
  check 'same configuration, real proxy: a look-alike of a listed domain is refused' chk_suffix_tricks
  check 'same configuration, real proxy: the exception host is refused on another port' chk_exc_name_other_port
  cfg_exc_only
  check 'same configuration, real proxy: the exception host with a trailing dot is refused on port 80' chk_exc_dotted
  cfg_plain
  check 'real proxy, default config: a private fixture is refused' chk_priv_fixture_denied
else
  fail 'the real proxy is back'
fi

# A proxy that listens on every address and takes anyone, on a network web is
# attached to: web using it shows the web check above can fail.
wide="$project-wide-proxy"
adhoc+=("$wide")
if docker create --name "$wide" --network "${project}_backend" --dns "$pub_ip" --user 65532:65532 --read-only --cap-drop ALL -v "$scratch/np-partial:/config:ro" \
  "$proxy_image" --listen 0.0.0.0:4750 --config /config/threattracker.yaml >/dev/null 2>&1 &&
  docker network connect "${project}_pub" "$wide" >/dev/null 2>&1 && docker start "$wide" >/dev/null 2>&1; then
  poll 40 bash -c 'docker logs "$0" 2>&1 | grep -q "egress policy loaded"' "$wide"
  wide_ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"${project}_backend\").IPAddress}}" "$wide")
  expect_leak 'web is served through a proxy that listens on every address of a network it is on (what the web check would catch)' web_uses_proxy "$wide_ip"
  docker rm -f "$wide" >/dev/null 2>&1
else
  fail 'start a proxy that listens on every address'
fi

# Client without limits (a throwaway container in the worker's network).
bfetch() { docker run --rm --network "container:$worker_id" -e HTTP_PROXY=http://egress-proxy:4750 -e HTTPS_PROXY=http://egress-proxy:4750 "$project-brokenclient:local" egress-fetch "$@" 2>&1; }
# b_leak URL WANT [TYPE...]: the broken client got the forbidden thing: a
# successful fetch containing WANT.
b_leak() { local want=$2; last=$(bfetch "$1" "${@:3}"); [[ $last == OK* && $last == *"$want"* ]]; }
expect_leak 'the sixth redirect is followed (client without limits)' b_leak http://public.test/redir/6 PUB
expect_leak 'an 11 MiB body is returned (client without limits)' b_leak http://public.test/big 'bytes=11534336'
expect_leak 'a 64 MiB gzip bomb is returned (client without limits)' b_leak http://public.test/gzbomb 'bytes=67108864'
expect_leak 'a response of the wrong content type is returned (client without limits)' b_leak http://public.test/html PUB
expect_leak 'a deflate response is returned undecoded (client without limits)' b_leak http://public.test/deflate 'status=200'
expect_leak 'a brotli response is returned undecoded (client without limits)' b_leak http://public.test/br 'status=200'
expect_leak 'stacked gzip is returned half-decoded (client without limits)' b_leak http://public.test/gzgz 'status=200'
slow_hangs() { # the broken client has no timeout: is it still waiting after 40 s, with the response already flowing?
  local name="$project-slow-broken"
  adhoc+=("$name")
  docker run -d --name "$name" --network "container:$worker_id" -e HTTP_PROXY=http://egress-proxy:4750 -e HTTPS_PROXY=http://egress-proxy:4750 "$project-brokenclient:local" egress-fetch http://public.test/slow >/dev/null 2>&1 || return 1
  sleep 40
  [ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null)" = true ]
  local rc=$?
  docker rm -f "$name" >/dev/null 2>&1
  return $rc
}
expect_leak 'a response that never ends is still being read after 40 s (client without a timeout)' slow_hangs
