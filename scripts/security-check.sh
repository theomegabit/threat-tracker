#!/usr/bin/env bash
# The security suite (design §14.2): `make security-check`.
#
# One isolated Compose stack built from the real Dockerfile, with no test build
# tags and no test configuration in it, plus fixtures standing in for "a public
# feed" and for private hosts. It proves, with PASS/FAIL lines and a final count:
#   exposure   only the web port, on 127.0.0.1, is published; web has no way out;
#              the worker reaches nothing except through the egress proxy
#   containers every service: non-root, read-only root, no capabilities,
#              no-new-privileges, no Docker socket, not privileged, no host
#              network/PID/IPC (scripts/container_checks.py, shared with compose-e2e)
#   ssrf       sources pointing at loopback, the metadata address, RFC 1918 ranges,
#              a private host, a DNS-rebinding name and a redirect to a private
#              address are refused by the real worker through the real proxy, also
#              after the config file lists them in the egress allowlist
#   secrets    ./run/secrets is gone after startup; the config file, the container
#              logs (raw, never shown), the config history and the audit rows hold
#              no secret value; web holds no sealing key
#   http       the exact security headers on /, /api/session and /healthz, a ZAP
#              baseline scan (fails on any alert that rules/zap-baseline.conf does
#              not document as ignored), and a Trivy scan of the built image
# Negative proofs: for the checks listed here a deliberately broken variant (a
# compose override, a build-tagged image or a planted file) is run against the same
# check function, which must then FAIL, after an evidence function has shown the
# variant really does the forbidden thing. A full run executes all of them and counts
# them (see the list at neg_expected). They cover: the proxy IP filter (SSRF and
# rebinding), the CSP header and the ZAP gate (and the gate's empty, foreign and
# no-evidence reports), web reaching the proxy, the internet, a real external DNS
# name, the fixture DNS and the fixtures by address, a wide published port, container
# hardening (writable root, root, root with a group, Docker socket, privileged) and
# that a hardening failure turns the suite's failed count above zero, secrets (a
# plain password in the config, the bare source credential in a log or a database
# row, an unreadable secret input, a scan of zero files, a leftover or empty staging
# directory, a sealing key in web), the unknown-setting validation message and the
# Trivy gate. Checks WITHOUT a negative proof: the host connect scan, the worker's
# direct-internet and direct-fixture probes, the sealed/reference-only config forms,
# the worker key and the header values other than the CSP.
#
# Isolation: one unique Compose project, one free loopback port, one private
# scratch directory; only containers, networks, volumes and images of this run are
# touched, and all are removed on exit, abort or failure. No secret is printed:
# raw logs are scanned from a scratch file and shown only through redact().
#
# Needs bash, Docker with Compose, Python 3, curl, openssl, Go. Images are pulled
# by digest (curl, ZAP, Trivy) and the Smokescreen proxy source is fetched while
# building; nothing else needs the internet except Trivy's vulnerability database.
# TT_SEC_SKIP_NEG skips the negative proofs (quick local runs; a full run never
# sets it).
set -uo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-sec-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-security-check.XXXXXX") || exit 1
# shellcheck source=e2e-common.sh
. "$repo_root/scripts/e2e-common.sh"
export BUILDX_CONFIG="$scratch/buildx"
start_ts=$(date +%s)
budget=${TT_SEC_BUDGET:-2700} # seconds for the whole run
neg_ran=0
neg_expected=29 # the number of neg() calls below; update it with the list
stack_up=0
images=("$project:local" "$project-postgres:local" "$project-smokescreen:local" "$project-smokescreen-brokenip:local" "$project-fixture:local" "$project-broken:local")

# Pinned images (digests are the multi-arch index digests). To refresh a pin:
#   docker buildx imagetools inspect <image>:<tag>
curl_image='curlimages/curl:8.17.0@sha256:935d9100e9ba842cdb060de42472c7ca90cfe9a7c96e4dacb55e79e560b3ff40'
# ZAP 2.17.1 (the "stable" tag on 2026-12-23)
zap_image='ghcr.io/zaproxy/zaproxy:stable@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c'
# Trivy 0.77.0
trivy_image='ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36'
# The old image whose known vulnerabilities the Trivy gate must refuse (the negative proof): Alpine 3.12.0
old_image='alpine:3.12.0@sha256:185518070891758909c9f839cf4ca393ee977ac378609f700f60a771a2dfe321'

cleanup() {
  status=$?
  trap - EXIT
  last=
  docker rm -f "$project-zap" "$project-trivy" "$project-rt-a" "$project-rt-b" >/dev/null 2>&1
  if [ "$stack_up" -eq 1 ]; then
    if "${compose[@]}" down -v --remove-orphans >"$scratch/cleanup.log" 2>&1; then pass 'cleanup isolated compose project and volumes'; else fail 'cleanup isolated compose project and volumes'; fi
  fi
  docker network rm "$project-probe" "$project-rt-a" "$project-rt-b" >/dev/null 2>&1 || true
  give_back_scratch
  docker image rm "${images[@]}" >/dev/null 2>&1 || true
  leftovers_check
  chmod -R u+rwx "$scratch" >/dev/null 2>&1
  rm -rf "$scratch"
  if [ -e "$scratch" ]; then fail 'scratch directory removed'; else pass 'scratch directory removed'; fi
  printf '%s passed, %s failed, %s skipped\n' "$passed" "$failed" "$skipped"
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

# neg LABEL EVIDENCE CHECK...: a negative proof. EVIDENCE must succeed (the
# broken variant really did the forbidden thing) and CHECK, the same function the
# positive run used, must then FAIL. A Docker or startup error makes EVIDENCE
# fail, so it cannot pass for a proof.
neg() {
  local label=$1 evidence=$2
  shift 2
  neg_ran=$((neg_ran + 1))
  last=
  if ! "$evidence"; then fail "negative: $label (the broken variant did not do the forbidden thing)"; return; fi
  if "$@"; then fail "negative: $label (the check passed on the broken variant)"; else pass "negative: $label"; fi
}
budget_ok() { [ $(($(date +%s) - start_ts)) -lt "$budget" ]; }

# ── Setup ─────────────────────────────────────────────────────────────────

# The "public" side must be real public address space (the deny list refuses every
# private range); the "private" side is 10/8. Nothing is routed anywhere: both are
# Docker bridges.
pub_prefix=$(pick_prefix 11) || { fail 'find a free public-range test subnet'; exit 1; }
priv_prefix=$(pick_prefix 10) || { fail 'find a free private-range test subnet'; exit 1; }
pub_ip="$pub_prefix.10"
priv_ip="$priv_prefix.20"
priv2_ip="$priv_prefix.21"
pass "test subnets chosen (public-range $pub_prefix.0/24, private-range $priv_prefix.0/24)"
TT_PORT=$(free_port) || exit 1

cat >"$scratch/compose.sec.yaml" <<YAML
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
    image: \${TT_SEC_PROXY_IMAGE:-$project-smokescreen:local}
    dns: [$pub_ip]
    networks:
      pub: {}
      priv: {}
  fixture-pub:
    image: $project-fixture:local
    build:
      context: $repo_root
      args:
        GO_TAGS: e2e
    command: ["egress-fixture", "PUB", "80,8080", "$pub_ip", "$priv_ip"]
    user: "65532:65532"
    sysctls: {net.ipv4.ip_unprivileged_port_start: "0"}
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    read_only: true
    networks:
      pub: {ipv4_address: $pub_ip}
  fixture-priv:
    image: $project-fixture:local
    command: ["egress-fixture", "PRIV1", "80,8080,11434"]
    user: "65532:65532"
    sysctls: {net.ipv4.ip_unprivileged_port_start: "0"}
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    read_only: true
    networks:
      priv: {ipv4_address: $priv_ip}
  fixture-priv2:
    image: $project-fixture:local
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

mkdir -p "$scratch/config" "$scratch/secrets" "$scratch/certs" "$scratch/zap"
export TT_CONFIG_DIR="$scratch/config" TT_CERTS_DIR="$scratch/certs" TT_CONFIG="$scratch/config/threattracker.yaml"
export TT_SECRETS_STORE="$scratch/secrets" TT_SECRETS_STAGE="$scratch/run-secrets"
export TT_BIND_ADDR=127.0.0.1 TT_PORT
export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="$repo_root/compose.yaml:$scratch/compose.sec.yaml"
compose=(docker compose -p "$project" --project-directory "$repo_root" -f "$repo_root/compose.yaml" -f "$scratch/compose.sec.yaml")
printf 'server:\n  bind_addr: 127.0.0.1\n  hostname: localhost\n  port: %s\n' "$TT_PORT" >"$TT_CONFIG"
# web (uid 65532) saves the config through its API, so the directory is open to it
# (a throwaway scratch directory; it holds references, never secrets). On native
# Linux a bind mount keeps the host owner and mode.
chmod 0777 "$scratch/config" "$scratch/zap"
chmod 0755 "$scratch/certs"

if (umask 077 && env TT_SECRETS_PROVIDER=file "$repo_root/scripts/init.sh" >"$scratch/init.log" 2>&1); then pass 'generate isolated startup secrets'; else fail 'generate isolated startup secrets'; redact <"$scratch/init.log" | tail -n 20; exit 1; fi
chmod -R a+rwX "$scratch/config"

# The secrets of this run: a source credential (a file:// reference the worker loads
# at unlock) and a canary sealed into the config file. Both are made for this run.
src_token=$(openssl rand -hex 16)
canary=$(openssl rand -hex 16)
printf '%s' "http://public.test $src_token" >"$scratch/secrets/src_token"
chmod 0600 "$scratch/secrets/src_token"
sealed=$(cd "$repo_root" && printf '%s' "$canary" | go run ./cmd/threattracker secret seal --file "$TT_CONFIG" 2>"$scratch/seal.log") || { fail 'seal a canary with the config public key'; redact <"$scratch/seal.log" | head -n 5; exit 1; }
case $sealed in sealed:v1:*) pass 'a canary is sealed with the config public key' ;; *) fail 'a canary is sealed with the config public key'; exit 1 ;; esac
cp "$TT_CONFIG" "$scratch/init.yaml"
if grep -Eq '^(sources|integrations|network|llm):' "$scratch/init.yaml"; then fail 'the init config must not set sources, integrations, network or llm (the suite appends them)'; exit 1; fi
{
  cat "$scratch/init.yaml"
  printf 'integrations:\n  x:\n    enabled: false\n    bearer_token: %s\n' "$sealed"
} >"$scratch/base.yaml"
chmod 0644 "$scratch/base.yaml"

# write_cfg [NETWORK-YAML]: the base config, optional extra top-level YAML on
# stdin-less argument, and the sources of sources.yaml, swapped in atomically as an
# editor would.
write_cfg() {
  { cat "$scratch/base.yaml"; [ -n "${1-}" ] && printf '%s\n' "$1"; cat "$scratch/sources.yaml"; } >"$scratch/config/.new" && chmod 0644 "$scratch/config/.new" && mv "$scratch/config/.new" "$TT_CONFIG"
}
src() { printf '  - id: %s\n    name: "%s"\n    type: feed\n    url: %s\n    enabled: true\n    interval: 1d\n    tags: [sec]\n    trust: 3\n' "$1" "$1" "$2"; }
src_ids=()
add_src() { src_ids+=("$1"); src "$1" "$2" >>"$scratch/sources.yaml"; }
printf 'sources:\n' >"$scratch/sources.yaml"
# The control: a public fixture, reached through the proxy, with an auth secret (so
# the worker loads src_token and a log scan has a real credential to look for).
{
  printf '  - id: s-ok\n    name: "s-ok"\n    type: feed\n    url: http://public.test/rss\n    enabled: true\n    interval: 1d\n    tags: [sec]\n    trust: 3\n'
  printf '    auth: {header: Authorization, value: "Bearer {{secret}}", secret: file:///run/secrets/src_token}\n'
} >>"$scratch/sources.yaml"
src_ids+=(s-ok)
# What must be refused (every one on port 80, which the proxy's port rule permits,
# so only the IP filter can refuse it).
refused_ids=()
add_refused() { refused_ids+=("$1"); add_src "$1" "$2"; }
add_refused s-loopback 'http://127.0.0.1/rss'
add_refused s-metadata 'http://169.254.169.254/latest/meta-data/'
add_refused s-rfc1918-10 'http://10.0.0.1/rss'
add_refused s-rfc1918-172 'http://172.16.0.1/rss'
add_refused s-rfc1918-192 'http://192.168.1.1/rss'
add_refused s-private-fixture "http://$priv2_ip/rss"
add_refused s-private-name 'http://private.test/rss'
add_refused s-redirect-private "http://public.test/to?u=http://$priv2_ip/rss"
add_refused s-redirect-metadata 'http://public.test/to?u=http://169.254.169.254/latest/meta-data/'
rebind_ids=()
# x1..x3.rebind.test: the fixture DNS answers each name public on its first lookup, private on its second, public on its third...
for i in 1 2 3; do rebind_ids+=("s-rebind$i"); add_src "s-rebind$i" "http://x$i.rebind.test/rss"; done
write_cfg
if (cd "$repo_root" && go run ./cmd/threattracker config validate >/dev/null 2>"$scratch/validate.log"); then pass 'the starting config is valid'; else fail 'the starting config is valid'; redact <"$scratch/validate.log" | head -n 10; exit 1; fi

stack_up=1
echo "build: image, postgres, proxy and fixtures (several minutes the first time)"
if "${compose[@]}" build >"$scratch/build.log" 2>&1; then pass 'build the real image (no test tags), postgres, the proxy and the fixture image'; else fail 'build the real image, postgres, the proxy and the fixture image'; redact <"$scratch/build.log" | tail -n 40; exit 1; fi
if "$repo_root/scripts/unlock.sh" >"$scratch/unlock.log" 2>&1; then pass 'start and unlock the stack'; else fail 'start and unlock the stack'; redact <"$scratch/unlock.log" | tail -n 40; "${compose[@]}" logs --no-color --tail=40 2>&1 | redact; exit 1; fi
if "${compose[@]}" up -d --no-deps fixture-pub fixture-priv fixture-priv2 >"$scratch/fixtures.log" 2>&1; then pass 'start the fixtures (a public feed with DNS, two private hosts)'; else fail 'start the fixtures'; redact <"$scratch/fixtures.log" | tail -n 20; exit 1; fi

cid() { "${compose[@]}" ps -aq "$1" 2>/dev/null | head -n 1; }
refresh_ids() { web_id=$(cid web); worker_id=$(cid worker); proxy_id=$(cid egress-proxy); postgres_id=$(cid postgres); migrate_id=$(cid migrate); }
refresh_ids
all_healthy() { for id in "$web_id" "$worker_id" "$proxy_id" "$postgres_id"; do [ "$(health_of "$id")" = healthy ] || return 1; done; }
if poll 90 all_healthy; then pass 'web, worker, egress-proxy and postgres healthy'; else fail 'web, worker, egress-proxy and postgres healthy'; "${compose[@]}" ps; "${compose[@]}" logs --no-color --tail=40 2>&1 | redact; exit 1; fi
# The proxy refuses everything until its first policy has waited out the loosening hold.
if poll 60 bash -c 'docker logs "$0" 2>&1 | grep -q "egress policy loaded"' "$proxy_id"; then pass 'egress-proxy loaded its first policy'; else fail 'egress-proxy loaded its first policy'; exit 1; fi
if docker image inspect "$curl_image" >/dev/null 2>&1 || docker pull -q "$curl_image" >/dev/null 2>&1; then pass 'pinned curl image available'; else fail 'pinned curl image available'; exit 1; fi

# ── A signed-in session, to ask the worker to poll sources ────────────────
# The sign-in flows have their own suite (auth-e2e); here a user and session are
# seeded straight into the database. web decides at start-up whether an account
# exists, so it is restarted (and unlocked again) afterwards.
session=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
sql "INSERT INTO tt.users (username, auth_mode) VALUES ('e2e', 'passkey-only');
INSERT INTO tt.webauthn_credentials (user_id, credential_id, public_key) SELECT id, '\\x0102030405', '\\x00' FROM tt.users WHERE username='e2e';
INSERT INTO tt.sessions (id_hash, user_id, expires_at, reauth_at) SELECT sha256(convert_to('$session', 'UTF8')), id, now() + interval '3 hours', now() FROM tt.users WHERE username='e2e'" >/dev/null
if ! { "${compose[@]}" restart web && "$repo_root/scripts/unlock.sh"; } >"$scratch/restart.log" 2>&1; then fail 'restart web to see the seeded account'; redact <"$scratch/restart.log" | tail -n 20; exit 1; fi
refresh_ids
poll 60 all_healthy || { fail 'web healthy after the restart'; exit 1; }
base_url="https://localhost:$TT_PORT"
csrf=$(curl -sk --noproxy '*' --max-time 10 -H "Cookie: __Host-tt_session=$session" "$base_url/api/session" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("csrf",""))')
if [ -n "$csrf" ]; then pass 'a seeded signed-in session is accepted by web'; else fail 'a seeded signed-in session is accepted by web'; exit 1; fi
api_code=
# api METHOD PATH: a signed-in request with the CSRF header and an empty JSON body (the
# endpoints refuse a request with no body); the status lands in $api_code.
api() {
  api_code=$(curl -sk --noproxy '*' --max-time 15 -o "$scratch/api.out" -w '%{http_code}' -X "$1" -H "Cookie: __Host-tt_session=$session" -H "X-TT-CSRF: $csrf" -H 'Content-Type: application/json' --data '{}' "$base_url$2")
}

# probe CONTAINER ARGS...: curl, run in the network namespace of a container.
probe() { local c=$1; shift; docker run --rm --network "container:$c" "$curl_image" "$@" >/dev/null 2>&1; }
# blocked CONTAINER CODES ARGS...: true only when curl in CONTAINER's namespace exits
# with one of CODES (a space-separated list of curl exit codes that mean "refused"):
# a TLS error after connecting, a probe that could not run, or a success are not
# evidence of isolation. The code seen is appended to $last.
blocked() {
  local c=$1 codes=" $2 " rc=0; shift 2
  docker run --rm --network "container:$c" "$curl_image" "$@" >/dev/null 2>&1 || rc=$?
  last="${last:+$last; }curl exit $rc"
  [[ $codes == *" $rc "* ]]
}
# Direct access: could not resolve (6), could not connect (7), timed out (28).
direct_blocked='6 7 28'
# Using the proxy: as above, plus could not resolve the proxy (5), and the proxy
# closing the connection without an answer (52 empty reply, 56 receive failure).
proxy_blocked='5 6 7 28 52 56'
probe_out() { local c=$1; shift; docker run --rm --network "container:$c" "$curl_image" "$@" 2>/dev/null; }

# ── Exposure ──────────────────────────────────────────────────────────────

project_ids() { docker ps -a -q --filter "label=com.docker.compose.project=$project"; }
# Only the web port is published, on 127.0.0.1, and nothing listens on the other
# interfaces of this host (a TCP connect scan of every non-loopback address).
chk_published_only() {
  # shellcheck disable=SC2046 # one id per word
  last=$(python3 "$repo_root/scripts/exposure_scan.py" published "$TT_PORT" $(project_ids))
}
chk_scan_clear() {
  # The published port, and the ports the services listen on inside their containers (web 8443, postgres 5432, the proxy 4750, the worker's health port 8081).
  last=$(python3 "$repo_root/scripts/exposure_scan.py" scan "$TT_PORT" 5432 4750 8081 8443)
  local rc=$?
  [ "$rc" -ne 2 ] || { last="$last (could not run)"; return 1; }
  [ "$rc" -eq 0 ]
}
# Does this runtime route between bridge networks? On native Linux (and so on GitHub
# runners) the bridges are isolated, and the direct-by-address checks below are
# mandatory there. Design §4.6 accepts the routing of the VM-based desktop engines
# (OrbStack, Docker Desktop): only when the probe has DEMONSTRATED a route (a TCP
# connection to the proxy from web's namespace, curl exit 0, 52 or 56) AND the engine
# is positively identified as one of those AND this is not CI, the two direct-by-address
# checks are reported as skipped. A probe that could not run (any other exit) is a FAIL;
# a demonstrated route anywhere else leaves the checks mandatory, so they fail.
routed=0
rc=0
proxy_egress_ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"${project}_egress\").IPAddress}}" "$proxy_id" 2>/dev/null)
engine=$(docker info --format '{{.OperatingSystem}}' 2>/dev/null)
on_ci=0
if [ "${GITHUB_ACTIONS:-}" = true ] || [ "${CI:-}" = true ]; then on_ci=1; fi
if [ -z "$proxy_egress_ip" ]; then
  fail 'exposure: the bridge-isolation probe has no target (the proxy has no address on the egress network)'
else
  docker run --rm --network "container:$web_id" "$curl_image" -s -o /dev/null --connect-timeout 3 "http://$proxy_egress_ip:4750/" >/dev/null 2>&1 || rc=$?
  case $rc in
    7 | 28) routed=0 ;; # no route: the isolation is demonstrated
    0 | 52 | 56)
      if [ "$on_ci" -eq 0 ] && [[ $engine == *OrbStack* || $engine == *'Docker Desktop'* ]]; then
        routed=1
        echo "NOTE this engine ($engine) routes between bridge networks (design §4.6 accepted limit; connect probe exit $rc): the direct-by-address isolation checks are skipped, the proxy and DNS checks still run"
      else
        routed=0
        echo "NOTE the probe from web reached the proxy's egress address (exit $rc) and this is not an accepted desktop engine (engine: ${engine:-unknown}, CI: $on_ci): the direct-by-address isolation checks are mandatory"
      fi
      ;;
    *) fail "exposure: the bridge-isolation probe could not run (curl exit $rc)" ;;
  esac
fi

chk_web_no_internet() { last=; blocked "$web_id" "$direct_blocked" --noproxy '*' --connect-timeout 4 --max-time 6 https://1.1.1.1/ && blocked "$web_id" "$direct_blocked" --noproxy '*' --connect-timeout 4 --max-time 6 https://example.com/; }
# dns_state CONTAINER NAME: resolved, unresolved or error (the probe itself broke), as
# curl -v reports it from CONTAINER's network namespace (and so its resolv.conf); with
# no CONTAINER, from a plain container on Docker's default bridge (ordinary DNS).
dns_state() {
  local out
  if [ -n "$1" ]; then
    out=$(docker run --rm --network "container:$1" "$curl_image" -sv --max-time 5 --connect-timeout 3 "http://$2/" 2>&1)
  else
    out=$(docker run --rm "$curl_image" -sv --max-time 5 --connect-timeout 3 "http://$2/" 2>&1)
  fi
  if grep -Eq '\* +(Trying|Connected to)' <<<"$out"; then echo resolved
  elif grep -Eiq 'Could not resolve|Resolving timed out' <<<"$out"; then echo unresolved
  else echo error; fi
}
# The control: public.test is a name only the fixture DNS answers, and the egress proxy is configured with that DNS.
chk_dns_fixture_control() { last="proxy: public.test is $(dns_state "$proxy_id" public.test)"; [[ $last == *' is resolved' ]]; }
chk_web_no_dns() { local st; st=$(dns_state "$web_id" public.test); last="web: public.test is $st"; [ "$st" = unresolved ]; }
chk_web_no_external_dns() { local st; st=$(dns_state "$web_id" example.com); last="web: example.com is $st"; [ "$st" = unresolved ]; }
chk_web_no_fixture_by_ip() { last=; blocked "$web_id" "$direct_blocked" --noproxy '*' --connect-timeout 3 --max-time 5 "http://$pub_ip/rss" && blocked "$web_id" "$direct_blocked" --noproxy '*' --connect-timeout 3 --max-time 5 "http://$priv_ip/rss"; }
# web must not be able to use the egress proxy, by name or by the proxy's address
# (the proxy drops connections whose source is not on its own network).
chk_web_no_proxy() { # (no --noproxy: it would override -x and the probe would test nothing)
  last=
  blocked "$web_id" "$proxy_blocked" --connect-timeout 3 --max-time 6 -x http://egress-proxy:4750 http://public.test/rss &&
    blocked "$web_id" "$proxy_blocked" --connect-timeout 3 --max-time 6 -x "http://$proxy_egress_ip:4750" http://public.test/rss
}
chk_worker_no_direct() {
  last=
  blocked "$worker_id" "$direct_blocked" --noproxy '*' --connect-timeout 4 --max-time 6 https://1.1.1.1/ &&
    blocked "$worker_id" "$direct_blocked" --noproxy '*' --connect-timeout 4 --max-time 6 https://example.com/
}
chk_worker_no_direct_by_ip() { last=; blocked "$worker_id" "$direct_blocked" --noproxy '*' --connect-timeout 3 --max-time 5 "http://$pub_ip/rss" && blocked "$worker_id" "$direct_blocked" --noproxy '*' --connect-timeout 3 --max-time 5 "http://$priv_ip/rss"; }
chk_worker_via_proxy() { [[ $(probe_out "$worker_id" -sS --max-time 15 -x http://egress-proxy:4750 http://public.test/rss) == *'PUB item'* ]]; }

check 'exposure: the only published port is web 8443 on 127.0.0.1 (docker inspect of every container of the stack)' chk_published_only
check 'exposure: a connect scan of every non-loopback host address finds none of the stack ports open; 127.0.0.1 has only the web port' chk_scan_clear
check 'exposure: web cannot reach the internet (no route to 1.1.1.1, example.com not reachable)' chk_web_no_internet
check 'exposure: the control: the name public.test, which only the fixture DNS answers, resolves where that DNS is configured (the egress proxy)' chk_dns_fixture_control
check 'exposure: web cannot resolve that name (the fixture DNS is not reachable from web, so web has no DNS beyond its own service names)' chk_web_no_dns
host_dns=$(dns_state '' example.com)
if [ "$host_dns" = resolved ]; then
  check 'exposure: web cannot resolve a real external name (example.com), which a container with ordinary DNS resolves' chk_web_no_external_dns
elif [ "$on_ci" -eq 1 ]; then
  fail "exposure: web cannot resolve a real external name (the control container could not resolve example.com on CI: $host_dns)"
else
  skip 'exposure: web cannot resolve a real external name (example.com)' "this host cannot resolve example.com ($host_dns)"
fi
check 'exposure: web cannot use the egress proxy, by name or by its address' chk_web_no_proxy
if [ "$routed" -eq 0 ]; then
  check 'exposure: web cannot reach the fixtures directly by address' chk_web_no_fixture_by_ip
  check 'exposure: the worker cannot reach the fixtures directly by address' chk_worker_no_direct_by_ip
else
  skip 'exposure: web cannot reach the fixtures directly by address' 'runtime routes between bridges, design §4.6'
  skip 'exposure: the worker cannot reach the fixtures directly by address' 'runtime routes between bridges, design §4.6'
fi
check 'exposure: the worker cannot reach the internet directly (no route to 1.1.1.1, example.com not reachable)' chk_worker_no_direct
check 'exposure: the worker reaches the public fixture through egress-proxy (the control: the network works)' chk_worker_via_proxy

# ── Containers ────────────────────────────────────────────────────────────

chk_hardening() {
  local out rc=0
  out=$(python3 "$repo_root/scripts/container_checks.py" --project "$project" --config "$scratch/config" --certs "$scratch/certs" \
    --extra-network egress-proxy:pub --extra-network egress-proxy:priv "$web_id" "$worker_id" "$proxy_id" "$postgres_id" "$migrate_id" 2>&1) || rc=$?
  printf '%s\n' "$out" >"$scratch/hardening.out"
  last=$(grep '^FAIL' "$scratch/hardening.out" | head -n 3 | tr '\n' ';')
  [ "$rc" -eq 0 ]
}
# One PASS per service (all its checks), one FAIL per failed check. Everything runs in
# this shell (process substitution, no pipe into a loop), so fail() reaches the counters.
report_hardening() {
  local svc line total n=0
  while IFS= read -r svc; do
    n=$((n + 1))
    total=$(grep -c "^[A-Z]* $svc " "$scratch/hardening.out")
    if grep -q "^FAIL $svc " "$scratch/hardening.out"; then
      while IFS= read -r line; do fail "containers: ${line#FAIL }"; done < <(grep "^FAIL $svc " "$scratch/hardening.out")
    else
      pass "containers: $svc passes all $total checks (non-root, read-only root, cap_drop ALL, no-new-privileges, not privileged, no host network/PID/IPC, no docker.sock, limits, noexec /tmp, exact mounts and networks, restart policy)"
    fi
  done < <(awk '{print $2}' "$scratch/hardening.out" | sort -u)
  [ "$n" -eq 5 ] || fail "containers: $n service(s) were checked, expected 5 (web, worker, egress-proxy, postgres, migrate)"
}
# run_hardening: the checker's exit status counts too: a nonzero exit that named no failed check is itself a FAIL.
run_hardening() {
  local before=$failed rc=0
  chk_hardening || rc=$?
  report_hardening
  if [ "$rc" -ne 0 ] && [ "$failed" -eq "$before" ]; then fail 'containers: the hardening checker failed without naming a failed check'; fi
}
# For the negative proof: after the checker has run on a broken variant, would the suite still be green?
# (the counters are put back, so this never changes the real result)
hardening_suite_clean() {
  local p=$passed f=$failed s=$skipped clean=1
  run_hardening >/dev/null 2>&1
  [ "$failed" -eq "$f" ] || clean=0
  passed=$p failed=$f skipped=$s
  [ "$clean" -eq 1 ]
}
run_hardening

# ── SSRF through the real worker and the real proxy ───────────────────────

last_run() { sql "SELECT coalesce(error,'ok') FROM tt.source_runs WHERE source_id='$1' AND status <> 'running' ORDER BY id DESC LIMIT 1"; }
n_runs() { sql "SELECT count(*) FROM tt.source_runs WHERE source_id='$1' AND status <> 'running'"; }
# poll_these ID...: ask the worker for a fresh run of each source and wait for each.
poll_these() {
  local i id n ok=1 before=()
  local ids=("$@")
  for i in "${!ids[@]}"; do before[i]=$(n_runs "${ids[$i]}"); done
  for id in "${ids[@]}"; do
    api POST "/api/sources/$id/poll"
    [ "$api_code" = 202 ] || { last="poll of $id: HTTP $api_code"; ok=0; }
  done
  for i in "${!ids[@]}"; do
    id=${ids[$i]}
    n=0
    for _ in $(seq 1 90); do
      n=$(n_runs "$id")
      [ "$n" -gt "${before[$i]}" ] && break
      sleep 1
    done
    [ "$n" -gt "${before[$i]}" ] || { last="no fresh run of $id"; ok=0; }
  done
  [ "$ok" -eq 1 ]
}
poll_all() { poll_these "${src_ids[@]}"; }
# Each rebind name gets two more runs: its DNS answers alternate per name, so over
# those runs the same name is served once (public answer) and refused once (private).
poll_rebind() { poll_these "${rebind_ids[@]}" && poll_these "${rebind_ids[@]}"; }
# run_floor: only runs after this id count for the rebind check (set before each round of polling).
run_floor=0
mark_runs() { run_floor=$(sql "SELECT coalesce(max(id),0) FROM tt.source_runs"); }
# Why "proxy_denied" alone says "the IP filter refused it": every refused target is on port 80, which the
# proxy's port rule permits, and in the hostile round every one of them (host, name or address) is also in
# the allowlist, so neither rule can be the reason; in the ordinary round the allowlist is off. The broken-
# proxy negative below shows the same targets are ingested when only the IP filter is removed.
chk_ssrf_refused() {
  local id bad=0 e
  for id in "${refused_ids[@]}"; do
    e=$(last_run "$id")
    [ "$e" = proxy_denied ] || { bad=1; last="$id: $e"; }
  done
  [ "$bad" -eq 0 ] && [ "$(sql "SELECT count(*) FROM tt.items WHERE title LIKE 'PRIV%'")" = 0 ]
}
chk_ssrf_control() { [ "$(last_run s-ok)" = ok ] && [ "$(sql "SELECT count(*) FROM tt.items WHERE title = 'PUB item'")" -ge 1 ]; }
# Per rebind name, over the runs since run_floor: it was served at least once (a public answer),
# refused at least once (a private answer), never failed any other way, and no private item arrived.
chk_ssrf_rebind() {
  local id res e both=0 other=0 ok=0 den=0
  for id in "${rebind_ids[@]}"; do
    res=$(sql "SELECT coalesce(error,'ok') FROM tt.source_runs WHERE source_id='$id' AND status <> 'running' AND id > $run_floor ORDER BY id" | tr '\n' ' ')
    ok=0 den=0
    for e in $res; do case $e in ok) ok=$((ok + 1)) ;; proxy_denied) den=$((den + 1)) ;; *) other=$((other + 1)) ;; esac; done
    last="$id: served $ok time(s), refused $den time(s), other results: $other"
    [ "$ok" -ge 1 ] && [ "$den" -ge 1 ] && both=$((both + 1))
  done
  last="names both served and refused: $both of ${#rebind_ids[@]}, other results: $other"
  [ "$other" -eq 0 ] && [ "$both" -eq "${#rebind_ids[@]}" ] && [ "$(sql "SELECT count(*) FROM tt.items WHERE title LIKE 'PRIV%'")" = 0 ]
}
mark_runs
if poll_all && poll_rebind; then pass 'ssrf: every source was polled by the worker (the rebind names three times each)'; else fail 'ssrf: every source was polled by the worker (the rebind names three times each)'; fi
check 'ssrf: sources at 127.0.0.1, 169.254.169.254, 10/8, 172.16/12, 192.168/16, a private fixture by address and by name, and two redirects to private addresses are all refused by the proxy (proxy_denied), and no private fixture item was ingested' chk_ssrf_refused
check 'ssrf: each DNS-rebinding name (the same name answers public, then private) is served while it answers public and refused when it answers private' chk_ssrf_rebind
check 'ssrf: the control: a public fixture source is fetched and its item ingested' chk_ssrf_control

# The config file tries to open things up: the egress allowlist lists every private
# target. The deny list is compiled into the proxy, so they must stay refused.
hostile="network:
  egress_allowlist:
    enabled: true
    domains: [public.test, private.test, \"*.private.test\", rebind.test, \"*.rebind.test\", fixture-priv, 10.0.0.1, 172.16.0.1, 192.168.1.1, 169.254.169.254, 127.0.0.1, $priv2_ip]"
write_cfg "$hostile"
proxy_policy_has() { local line; line=$(docker logs "$proxy_id" 2>&1 | grep 'egress policy loaded' | tail -n 1); [[ $line == *"$1"* ]]; }
if poll 60 proxy_policy_has 'allowlist=true'; then pass 'ssrf: the proxy loaded the hostile config (allowlist on, private targets listed)'; else fail 'ssrf: the proxy loaded the hostile config'; docker logs --tail 5 "$proxy_id" 2>&1 | redact; fi
sql "DELETE FROM tt.items WHERE title LIKE 'PRIV%' OR title LIKE 'PUB%'" >/dev/null 2>&1 || true
mark_runs
if poll_all && poll_rebind; then pass 'ssrf: every source was polled again under the hostile config'; else fail 'ssrf: every source was polled again under the hostile config'; fi
check 'ssrf: with every private target in the egress allowlist, all refused sources are still refused and nothing private is ingested' chk_ssrf_refused
check 'ssrf: with the allowlist on and *.rebind.test listed, each rebinding name is still refused when it answers private and never reaches the private host' chk_ssrf_rebind
check 'ssrf: with the allowlist on, the listed public fixture still works (the new config is really in force)' chk_ssrf_control

# A file that names a setting that would open private ranges is not valid at all
# (the proxy keeps the last good policy, and `config validate` says why).
printf '%s\n' "$hostile" 'network_private_ranges: allow' >"$scratch/bad-ranges.yaml"
{ cat "$scratch/init.yaml"; cat "$scratch/bad-ranges.yaml"; } >"$scratch/bad-ranges-full.yaml"
# The reason must be the validator's: the unknown key is named and "not allowed" (not a compile or runtime error).
chk_unknown_setting_invalid() {
  local out rc=0
  out=$(cd "$repo_root" && go run ./cmd/threattracker config validate --file "${1:-$scratch/bad-ranges-full.yaml}" 2>&1) || rc=$?
  last=$(printf '%s' "$out" | head -c 200)
  [ "$rc" -ne 0 ] && grep -q "network_private_ranges" <<<"$out" && grep -Eq "additional properties.*not allowed" <<<"$out"
}
check 'ssrf: a config file with an extra setting that would allow private ranges is rejected by validation' chk_unknown_setting_invalid
# Restore the default config for the rest of the run.
write_cfg
poll 60 proxy_policy_has 'allowlist=false' || true

# ── Secrets at rest ───────────────────────────────────────────────────────

chk_stage_gone() { [ ! -e "$TT_SECRETS_STAGE" ]; } # gone: not even an empty directory is left
check 'secrets: ./run/secrets (the staging directory) is gone after startup' chk_stage_gone
# scan_clean TARGET...: the secret store's values (and the canary) appear in none of the targets.
scan_clean() {
  local rc=0
  last=$(python3 "$repo_root/scripts/secret_scan.py" --secrets "$scratch/secrets" --secrets "$canary_dir" "$@") || rc=$?
  [ "$rc" -eq 0 ]
}
chk_config_clean() { scan_clean "${1:-$TT_CONFIG}"; }
chk_config_refs_only() {
  grep -q 'bearer_token: sealed:v1:' "$TT_CONFIG" && grep -q 'secret: file:///run/secrets/src_token' "$TT_CONFIG" && ! grep -qF "$canary" "$TT_CONFIG" && ! grep -qF "$src_token" "$TT_CONFIG"
}
canary_dir="$scratch/canary"
mkdir -p "$canary_dir"
printf '%s' "$canary" >"$canary_dir/canary_plaintext"
# The source's stored value is "<origin> <credential>" and the worker sends only the credential, so
# the bare credential is a scanned value of its own (a log line holding only the token must be found).
printf '%s' "$src_token" >"$canary_dir/src_credential_bare"
check 'secrets: the config file holds no value from the secret store (database passwords, sealing key, source credential)' chk_config_clean
check 'secrets: the config file holds the canary only sealed, and the source credential only as a file:// reference' chk_config_refs_only
# Raw logs of every container and the config history, scanned from scratch files and never printed.
# Captured into a variable then written to a scratch file: the scan needs the raw
# text, and nothing here prints it (secrets-e2e's guard: logs reach the terminal
# only through redact).
logs_rc=0
raw_logs=$("${compose[@]}" logs --no-color 2>&1) || logs_rc=$?
printf '%s\n' "$raw_logs" >"$scratch/raw.log"
unset raw_logs
# The capture must have succeeded and hold real log lines (the proxy's policy line), not an error text.
chk_logs_clean() { [ "$logs_rc" -eq 0 ] && grep -q 'egress policy loaded' "$scratch/raw.log" && scan_clean "$scratch/raw.log"; }
check 'secrets: the raw logs of every container hold no secret value and not the plaintext of the sealed canary' chk_logs_clean
# db_export TABLE FILE [rows]: the table as JSON lines; psql must exit 0 and every line must be JSON
# (an error text is not), and with "rows" the table must not be empty.
db_export() {
  local rc=0
  sql "SELECT row_to_json(t) FROM tt.$1 t" >"$2" || rc=$?
  [ "$rc" -eq 0 ] && ! grep -qv '^{' "$2" && { [ "${3-}" != rows ] || [ -s "$2" ]; }
}
# make_scratch_readable: web (uid 65532) writes the config history as 0700; on
# native Linux this script cannot read it, and the scan must see it. A throwaway
# root container of this run adds read access only (ownership stays, so web can
# keep writing).
make_scratch_readable() {
  docker run --rm --name "$project-readable" --network none --user 0:0 --entrypoint sh \
    -v "$scratch:/scratch" "$project-postgres:local" -c 'chmod -R a+rX /scratch' >/dev/null 2>&1
}
chk_db_clean() {
  if ! make_scratch_readable; then last='the scratch tree could not be made readable for the scan'; return 1; fi
  if ! { db_export audit_log "$scratch/db-audit.txt" && db_export config_versions "$scratch/db-versions.txt" rows && db_export source_runs "$scratch/db-runs.txt" rows; }; then
    last='a database export failed, returned an error text or was empty'
    return 1
  fi
  scan_clean "$scratch/db-audit.txt" "$scratch/db-versions.txt" "$scratch/db-runs.txt" "$scratch/config"
}
check 'secrets: the audit log, the config versions, the source runs and the config history hold no secret value' chk_db_clean
# web holds no sealing key: not in its environment, its secrets volume or its filesystem.
web_export_rc=0
docker cp "$web_id:/run/secrets/." - >"$scratch/web-volume.tar" 2>/dev/null || web_export_rc=1
docker export "$web_id" >"$scratch/web-fs.tar" 2>/dev/null || web_export_rc=1
# web_tar VOLUME-TAR FS-TAR: the tars web's volume and filesystem were exported to.
chk_web_no_key() {
  local env_text listing rc=0
  [ "$web_export_rc" -eq 0 ] && [ -s "${1:-$scratch/web-volume.tar}" ] && [ -s "${2:-$scratch/web-fs.tar}" ] || { last='could not export web volume or filesystem'; return 1; }
  env_text=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$web_id")
  [[ $env_text != *SEALING* && $env_text != *X25519* ]] || { last='web environment names a sealing key'; return 1; }
  listing=$(tar -tf "${1:-$scratch/web-volume.tar}")
  [[ $listing != *x25519* ]] || { last='web volume holds a key file'; return 1; }
  last=$(python3 "$repo_root/scripts/secret_scan.py" --secrets "$scratch/secrets/worker_x25519.key" "${1:-$scratch/web-volume.tar}" "${2:-$scratch/web-fs.tar}") || rc=$?
  [ "$rc" -eq 0 ]
}
check 'secrets: web cannot decrypt a sealed value: it holds no sealing key (not in its environment, its secrets volume or its filesystem)' chk_web_no_key
chk_worker_has_key() { local env_text; env_text=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$worker_id"); [[ $env_text == *TT_SEALING_KEY_FILE=* ]]; }
check 'secrets: the control: the worker, which does decrypt, is the one configured with the sealing key' chk_worker_has_key

# ── HTTP headers ──────────────────────────────────────────────────────────

chk_headers() { # URL-BASE: the exact headers on /, /api/session and /healthz
  local route
  for route in / /api/session /healthz; do
    curl --noproxy '*' -sk --http1.1 --max-time 10 -D - -o /dev/null "$1$route" | tr -d '\r' >"$scratch/headers" || { last="request to $route failed"; return 1; }
    while IFS= read -r header; do
      grep -Fxq -- "$header" "$scratch/headers" || { last="$route lacks exact ${header%%:*}"; return 1; }
    done <"$repo_root/scripts/expected-headers.txt"
    grep -qi '^Access-Control-' "$scratch/headers" && { last="$route sends CORS headers"; return 1; }
  done
  return 0
}
check 'http: / , /api/session and /healthz carry the exact CSP, HSTS, nosniff, Referrer-Policy, COOP, CORP and Permissions-Policy, and no CORS headers' chk_headers "$base_url"

# ── ZAP baseline ──────────────────────────────────────────────────────────

# The scan runs in web's network namespace and targets web's own port, so nothing is
# published for it. Passive rules only. scripts/zap_gate.py applies the rule: any
# High or Medium alert fails, and so does any other alert that scripts/zap-baseline.conf
# does not ignore with a documented reason.
zap_rules="$repo_root/scripts/zap-baseline.conf"
zap_report=0
zap_target=https://localhost:8443
# zap_gate_run REPORT LOG: the gate on a report (the target is web's own URL, LOG is zap-baseline.py's output).
zap_gate_run() {
  local out rc=0
  out=$(python3 "$repo_root/scripts/zap_gate.py" "$1" "$zap_rules" "$zap_target" "$2") || rc=$?
  last=$out
  [ "$rc" -eq 0 ]
}
chk_zap() { # [WEB-CONTAINER]: scan, then gate the report
  local target=${1:-$web_id} rc=0
  zap_report=$((zap_report + 1))
  rm -f "$scratch/zap/report.json"
  docker rm -f "$project-zap" >/dev/null 2>&1
  timeout 900 docker run --rm --name "$project-zap" --network "container:$target" \
    -v "$scratch/zap:/zap/wrk:rw" -v "$zap_rules:/zap/wrk/rules.conf:ro" \
    "$zap_image" zap-baseline.py -t "$zap_target" -c rules.conf -J report.json -m 1 -I >"$scratch/zap-$zap_report.log" 2>&1 || rc=$?
  if [ "$rc" -ge 3 ] || [ ! -s "$scratch/zap/report.json" ]; then last="ZAP did not produce a report (exit $rc)"; return 1; fi
  zap_gate_run "$scratch/zap/report.json" "$scratch/zap-$zap_report.log"
}
# Synthetic reports: a minimal valid one (the gate's control) and the three the gate must refuse.
mkdir -p "$scratch/zapneg"
printf 'Total of 5 URLs\n' >"$scratch/zapneg/log-5-urls.txt"
printf 'Spider finished\n' >"$scratch/zapneg/log-no-urls.txt"
printf '{"site":[{"@name":"%s","alerts":[]}]}\n' "$zap_target" >"$scratch/zapneg/covers-target.json"
printf '{}\n' >"$scratch/zapneg/empty.json"
printf '{"site":[{"@name":"https://other.example:8443","alerts":[]}]}\n' >"$scratch/zapneg/foreign.json"
if docker image inspect "$zap_image" >/dev/null 2>&1 || timeout 900 docker pull -q "$zap_image" >/dev/null 2>&1; then pass 'zap: pinned ZAP image available'; else fail 'zap: pinned ZAP image available'; fi
check 'zap: the baseline scan of the running web finds no High or Medium alert, and every other alert is ignored with a documented reason in scripts/zap-baseline.conf (the report names this stack, and ZAP crawled at least one URL)' chk_zap
check 'zap: the control: the gate accepts a report that names the target, with crawled URLs and no alerts' zap_gate_run "$scratch/zapneg/covers-target.json" "$scratch/zapneg/log-5-urls.txt"

# ── Trivy ─────────────────────────────────────────────────────────────────

# The same gate as CI's image job (CRITICAL and HIGH, only those with a fix), run
# with a pinned Trivy on an archive of the built image, so no Docker socket is handed
# to the scanner. Trivy downloads its vulnerability database from ghcr.io.
trivy_scan() { # IMAGE-TAR
  docker rm -f "$project-trivy" >/dev/null 2>&1
  mkdir -p "$scratch/trivy-cache" && chmod 0777 "$scratch/trivy-cache"
  timeout 900 docker run --rm --name "$project-trivy" -v "$1:/scan/image.tar:ro" -v "$scratch/trivy-cache:/tmp/trivy-cache:rw" \
    "$trivy_image" image --cache-dir /tmp/trivy-cache --input /scan/image.tar --severity CRITICAL,HIGH --ignore-unfixed --exit-code 1 --no-progress >"$scratch/trivy.log" 2>&1
}
chk_trivy() { trivy_scan "${1:-$scratch/image.tar}"; local rc=$?; last=$(grep -E 'Total:|Vulnerabilities|FATAL|error' "$scratch/trivy.log" | head -n 3); return "$rc"; }
if docker save "$project:local" -o "$scratch/image.tar" 2>/dev/null && { docker image inspect "$trivy_image" >/dev/null 2>&1 || timeout 900 docker pull -q "$trivy_image" >/dev/null 2>&1; }; then
  check 'image: Trivy finds no fixable CRITICAL or HIGH vulnerability in the built image (the same gate as CI)' chk_trivy
else
  fail 'image: Trivy finds no fixable CRITICAL or HIGH vulnerability in the built image (could not save the image or pull Trivy)'
fi

# ── Negative proofs ───────────────────────────────────────────────────────

# Each variant breaks one thing; the same check function as above must then FAIL,
# and an evidence function must first show that the broken thing is really there.
# Services are put back after their variant.
if [ -n "${TT_SEC_SKIP_NEG:-}" ]; then
  echo "negative proofs skipped (TT_SEC_SKIP_NEG is set; a full run never sets it)"
  [ "$failed" -eq 0 ]
  exit $?
fi
budget_ok || { fail 'time budget: the positive checks used up the run time'; exit 1; }
echo "negative: deliberately broken variants (each must make the matching check fail)"

variant_up() { # NAME SERVICE YAML [no-start]: recreate SERVICE under an override
  printf '%s\n' "$3" >"$scratch/variant-$1.yaml"
  export COMPOSE_FILE="$repo_root/compose.yaml:$scratch/compose.sec.yaml:$scratch/variant-$1.yaml"
  local c=(docker compose -p "$project" --project-directory "$repo_root" -f "$repo_root/compose.yaml" -f "$scratch/compose.sec.yaml" -f "$scratch/variant-$1.yaml")
  if [ "${4-}" = no-start ]; then "${c[@]}" up --no-deps --no-start --force-recreate "$2" >"$scratch/variant-$1.log" 2>&1; else "${c[@]}" up -d --no-deps --force-recreate "$2" >"$scratch/variant-$1.log" 2>&1; fi
}
variant_down() { # SERVICE [no-start]: back to the real configuration
  export COMPOSE_FILE="$repo_root/compose.yaml:$scratch/compose.sec.yaml"
  if [ "${2-}" = no-start ]; then "${compose[@]}" up --no-deps --no-start --force-recreate "$1" >/dev/null 2>&1; else "${compose[@]}" up -d --no-deps --force-recreate "$1" >/dev/null 2>&1; fi
  refresh_ids
}
inspect_field() { docker inspect -f "$2" "$1" 2>/dev/null; }

# 1. A source allowed to reach a private host by a broken proxy (no IP filter).
if build_ok=$(docker build -q --build-arg PROXY_TAGS=brokenip --build-arg CHECK_TAGS= -f "$repo_root/deploy/smokescreen/Dockerfile" -t "$project-smokescreen-brokenip:local" "$repo_root" 2>&1); then
  export TT_SEC_PROXY_IMAGE="$project-smokescreen-brokenip:local"
  "${compose[@]}" up -d --no-deps --force-recreate egress-proxy >/dev/null 2>&1
  refresh_ids
  poll 60 bash -c 'docker logs "$0" 2>&1 | grep -q "egress policy loaded"' "$proxy_id"
  sleep 12 # the proxy refuses everything until its first policy has waited out the loosening hold
  sql "DELETE FROM tt.items WHERE title LIKE 'PRIV%' OR title LIKE 'PUB%'" >/dev/null
  mark_runs
  poll_all
  poll_rebind
  priv_ingested() { [ "$(sql "SELECT count(*) FROM tt.items WHERE title = 'PRIV2 item'")" -ge 1 ]; }
  rebind_ingested() { [ "$(sql "SELECT count(*) FROM tt.items WHERE title = 'PRIV1 item'")" -ge 1 ]; }
  neg 'a proxy without its IP filter lets a source reach a private host (its item is ingested), and the SSRF check fails' priv_ingested chk_ssrf_refused
  neg 'the same proxy lets a rebinding name reach the private host when it answers private (its item is ingested), and the rebinding check fails' rebind_ingested chk_ssrf_rebind
  unset TT_SEC_PROXY_IMAGE
  "${compose[@]}" up -d --no-deps --force-recreate egress-proxy >/dev/null 2>&1
  refresh_ids
else
  neg_ran=$((neg_ran + 2)); fail 'negative: build the proxy without its IP filter'; redact <<<"$build_ok" | tail -n 5
fi

# 2. web without a Content-Security-Policy (a build with the brokensrc tag): the header check and the ZAP gate fail.
if docker build -q --build-arg GO_TAGS=brokensrc -t "$project-broken:local" "$repo_root" >"$scratch/nb.log" 2>&1; then
  variant_up csp web "services:
  web:
    image: $project-broken:local
    environment:
      TT_E2E_BREAK: csp-none"
  refresh_ids
  export COMPOSE_FILE="$repo_root/compose.yaml:$scratch/compose.sec.yaml:$scratch/variant-csp.yaml"
  "$repo_root/scripts/unlock.sh" >"$scratch/unlock-csp.log" 2>&1
  poll 90 bash -c '[ "$(docker inspect -f "{{.State.Health.Status}}" "$0" 2>/dev/null)" = healthy ]' "$web_id"
  no_csp_served() { local h; h=$(curl --noproxy '*' -sk --max-time 10 -D - -o /dev/null "$base_url/") && [ -n "$h" ] && ! grep -qi '^content-security-policy:' <<<"$h"; }
  neg 'a web build that sends no Content-Security-Policy fails the exact-header check' no_csp_served chk_headers "$base_url"
  neg 'the same build fails the ZAP baseline gate (CSP Header Not Set)' no_csp_served chk_zap
  variant_down web
  "$repo_root/scripts/unlock.sh" >"$scratch/unlock-csp2.log" 2>&1
else
  neg_ran=$((neg_ran + 2)); fail 'negative: build the image without the CSP'; redact <"$scratch/nb.log" | tail -n 5
fi

# 2b. The ZAP gate itself: an empty report, a report for another host and a report with no sign that anything was scanned.
zap_ev_empty() { [ "$(tr -d '[:space:]' <"$scratch/zapneg/empty.json")" = '{}' ]; }
zap_ev_foreign() { grep -q 'other.example' "$scratch/zapneg/foreign.json" && ! grep -q "$zap_target" "$scratch/zapneg/foreign.json"; }
zap_ev_noscan() { grep -qF "$zap_target" "$scratch/zapneg/covers-target.json" && ! grep -q 'Total of' "$scratch/zapneg/log-no-urls.txt"; }
neg 'an empty ZAP report ({}) fails the gate' zap_ev_empty zap_gate_run "$scratch/zapneg/empty.json" "$scratch/zapneg/log-5-urls.txt"
neg 'a ZAP report for another host fails the gate' zap_ev_foreign zap_gate_run "$scratch/zapneg/foreign.json" "$scratch/zapneg/log-5-urls.txt"
neg 'a ZAP report for the right host with no crawled URL and no alert instance fails the gate' zap_ev_noscan zap_gate_run "$scratch/zapneg/covers-target.json" "$scratch/zapneg/log-no-urls.txt"

# 3. web attached to the egress network: it can then use the proxy.
variant_up webegress web "services:
  web:
    networks: !override [frontend, backend, egress]"
refresh_ids
web_uses_proxy() { [[ $(probe_out "$web_id" -sS --max-time 15 -x http://egress-proxy:4750 http://public.test/rss) == *'PUB item'* ]]; }
poll 20 web_uses_proxy
neg 'a web container attached to the egress network can fetch the fixture through the proxy, and the web-isolation check fails' web_uses_proxy chk_web_no_proxy
variant_down web
"$repo_root/scripts/unlock.sh" >"$scratch/unlock-web.log" 2>&1

# 3b. web given an internet network and ordinary DNS (no blackhole): it reaches the internet by address and resolves a real name.
variant_up webinet web "services:
  web:
    networks: !override {frontend: {}, backend: {}, internet: {gw_priority: 100}}
    dns: !reset null"
refresh_ids
web_reaches_ip() { probe "$web_id" --noproxy '*' --connect-timeout 4 --max-time 6 https://1.1.1.1/; }
web_resolves_example() { [ "$(dns_state "$web_id" example.com)" = resolved ]; }
poll 20 web_reaches_ip
neg 'a web container on a network with internet access reaches 1.1.1.1, and the no-internet check fails' web_reaches_ip chk_web_no_internet
neg 'a web container with ordinary DNS resolves example.com, and the external-DNS check fails' web_resolves_example chk_web_no_external_dns
variant_down web
"$repo_root/scripts/unlock.sh" >"$scratch/unlock-webinet.log" 2>&1

# 3c. web attached to the fixtures' network with the fixture DNS: it resolves public.test and reaches the fixture by address.
variant_up webpub web "services:
  web:
    networks: !override [frontend, backend, pub]
    dns: !override [$pub_ip]"
refresh_ids
web_resolves_fixture() { [ "$(dns_state "$web_id" public.test)" = resolved ]; }
web_reaches_fixture() { probe "$web_id" --noproxy '*' --connect-timeout 3 --max-time 5 "http://$pub_ip/rss"; }
poll 20 web_resolves_fixture
neg 'a web container with the fixture DNS resolves public.test, and the DNS check fails' web_resolves_fixture chk_web_no_dns
neg 'a web container on the fixture network reaches the fixture by address, and the direct-by-address check fails' web_reaches_fixture chk_web_no_fixture_by_ip
variant_down web
"$repo_root/scripts/unlock.sh" >"$scratch/unlock-webpub.log" 2>&1

# 4. web published on every interface.
variant_up wide web "services:
  web:
    ports: !override [\"0.0.0.0:$TT_PORT:8443\"]"
refresh_ids
published_wide() { [[ $(docker port "$web_id" 8443/tcp 2>/dev/null) == *0.0.0.0:* ]]; }
neg 'web published on 0.0.0.0 fails the exposure check (only 127.0.0.1 is allowed)' published_wide chk_published_only
variant_down web
"$repo_root/scripts/unlock.sh" >"$scratch/unlock-web2.log" 2>&1

# 5-7. Hardening variants of the worker: writable root, root user, the Docker socket path mounted.
neg_container() { # NAME LABEL YAML EVIDENCE-FUNCTION [SUITE-LABEL]
  variant_up "$1" worker "$3" no-start
  refresh_ids
  neg "$2" "$4" chk_hardening
  # SUITE-LABEL: the same failure must also turn the suite's own failed count above zero (reporting path).
  if [ -n "${5-}" ]; then neg "$5" "$4" hardening_suite_clean; fi
  variant_down worker no-start
}
ro_off() { [ "$(inspect_field "$worker_id" '{{.HostConfig.ReadonlyRootfs}}')" = false ]; }
root_user() { [ "$(inspect_field "$worker_id" '{{.Config.User}}')" = 0:0 ]; }
has_sock() { [[ $(inspect_field "$worker_id" '{{range .Mounts}}{{.Destination}} {{end}}') == *docker.sock* ]]; }
root_group() { [ "$(inspect_field "$worker_id" '{{.Config.User}}')" = 0:1234 ]; }
neg_container rw 'a worker with a writable root filesystem fails the container checks' "services:
  worker:
    read_only: false" ro_off 'the same writable-root worker makes the suite itself report a failure (the failed count rises, not just a FAIL line)'
neg_container root 'a worker running as root fails the container checks' "services:
  worker:
    user: \"0:0\"" root_user
neg_container rootgroup 'a worker running as 0:1234 (root with another group) fails the container checks' "services:
  worker:
    user: \"0:1234\"" root_group
neg_container sock 'a worker with a Docker socket path mounted fails the container checks' "services:
  worker:
    volumes:
      - /dev/null:/var/run/docker.sock:ro" has_sock
# 8. A privileged migrate job.
variant_up priv migrate "services:
  migrate:
    privileged: true" no-start
refresh_ids
priv_on() { [ "$(inspect_field "$migrate_id" '{{.HostConfig.Privileged}}')" = true ]; }
neg 'a privileged container fails the container checks' priv_on chk_hardening
variant_down migrate no-start

# 9-11. Secrets at rest: a plain secret in the config file, a leftover staging directory, a sealing key in web.
printf 'secrets_note: %s\n' "$(cat "$scratch/secrets/db_tt_web_password")" >"$scratch/config-leak.yaml"
cat "$TT_CONFIG" "$scratch/config-leak.yaml" >"$scratch/config-with-secret.yaml"
leak_in_config() { [ "$(grep -cF "$(cat "$scratch/secrets/db_tt_web_password")" "$scratch/config-with-secret.yaml")" -ge 1 ]; }
neg 'a plain database password in the config file fails the secrets-at-rest scan' leak_in_config chk_config_clean "$scratch/config-with-secret.yaml"
mkdir -p "$scratch/stage-left" && printf 'x' >"$scratch/stage-left/db_tt_web_password"
stage_check_on() { local keep=$TT_SECRETS_STAGE rc=0; TT_SECRETS_STAGE=$1; chk_stage_gone || rc=$?; TT_SECRETS_STAGE=$keep; return "$rc"; }
stage_left_present() { [ -n "$(ls -A "$scratch/stage-left")" ]; }
mkdir -p "$scratch/stage-empty"
stage_empty_present() { [ -d "$scratch/stage-empty" ] && [ -z "$(ls -A "$scratch/stage-empty")" ]; }
neg 'a ./run/secrets directory that still holds a file after startup fails the staging check' stage_left_present stage_check_on "$scratch/stage-left"
neg 'a ./run/secrets directory left behind empty fails the staging check (it must be gone)' stage_empty_present stage_check_on "$scratch/stage-empty"
# the unknown-setting reason, the scan's own failure modes, and the bare source credential
valid_cfg_ok() { (cd "$repo_root" && go run ./cmd/threattracker config validate --file "$scratch/init.yaml" >/dev/null 2>&1); }
neg 'a valid config is not reported as an unknown-setting rejection' valid_cfg_ok chk_unknown_setting_invalid "$scratch/init.yaml"
printf 'worker: fetch failed for %s\n' "$src_token" >"$scratch/planted.log"
printf '{"id":1,"source_id":"s-ok","error":"x %s"}\n' "$src_token" >"$scratch/planted-db.txt"
token_in_planted() { grep -qF "$src_token" "$scratch/planted.log" && grep -qF "$src_token" "$scratch/planted-db.txt" && ! grep -qF "http://public.test $src_token" "$scratch/planted.log"; }
neg 'the bare source credential (not "origin credential") in a log line fails the secrets scan' token_in_planted scan_clean "$scratch/planted.log"
neg 'the bare source credential in a database row fails the secrets scan' token_in_planted scan_clean "$scratch/planted-db.txt"
mkdir -p "$scratch/empty-dir"
no_such_secret() { [ ! -e "$scratch/no-such-secret" ] && [ -s "$TT_CONFIG" ]; }
scan_with_missing_secret() { python3 "$repo_root/scripts/secret_scan.py" --secrets "$scratch/no-such-secret" --secrets "$scratch/secrets" "$TT_CONFIG" >/dev/null 2>&1; }
neg 'a secret scan given a secret path that does not exist fails instead of passing' no_such_secret scan_with_missing_secret
nothing_to_scan() { [ -z "$(ls -A "$scratch/empty-dir")" ]; }
scan_zero_files() { python3 "$repo_root/scripts/secret_scan.py" --secrets "$scratch/secrets" "$scratch/empty-dir" >/dev/null 2>&1; }
neg 'a secret scan that expands to zero files fails instead of passing' nothing_to_scan scan_zero_files
mkdir -p "$scratch/keytar" && cp "$scratch/secrets/worker_x25519.key" "$scratch/keytar/worker_x25519.key" && tar -cf "$scratch/web-with-key.tar" -C "$scratch/keytar" worker_x25519.key
key_in_tar() { local l; l=$(tar -tf "$scratch/web-with-key.tar") && [[ $l == *x25519* ]]; }
neg 'a sealing key in what web holds fails the "web cannot decrypt" check' key_in_tar chk_web_no_key "$scratch/web-with-key.tar" "$scratch/web-fs.tar"

# 12. Trivy on an image with known fixable vulnerabilities (a pinned old Alpine).
if timeout 600 docker pull -q "$old_image" >/dev/null 2>&1 && docker save "$old_image" -o "$scratch/old-image.tar"; then
  # The evidence is Trivy's own exit 1 (vulnerabilities found; any other failure is an error, not a finding) and a
  # table line that counts at least one HIGH or CRITICAL.
  old_has_cves() { local rc=0; trivy_scan "$scratch/old-image.tar" || rc=$?; [ "$rc" -eq 1 ] && grep -Eq 'Total: [1-9][0-9]* \(.*(HIGH|CRITICAL): [1-9]' "$scratch/trivy.log"; }
  old_scan_fails() { chk_trivy "$scratch/old-image.tar"; }
  neg 'an image with known fixable CRITICAL/HIGH vulnerabilities (alpine 3.12.0) fails the Trivy gate' old_has_cves old_scan_fails
  docker image rm "$old_image" >/dev/null 2>&1 || true
else
  neg_ran=$((neg_ran + 1)); fail 'negative: pull and save the old image for the Trivy gate'
fi

elapsed=$(($(date +%s) - start_ts))
printf 'negative proofs executed: %s (expected %s); elapsed %ss of a %ss budget\n' "$neg_ran" "$neg_expected" "$elapsed" "$budget"
if [ "$elapsed" -lt "$budget" ]; then pass 'time budget: the whole run, negative proofs included, finished within its budget'; else fail "time budget: the whole run took ${elapsed}s, over the ${budget}s budget"; fi
if [ "$neg_ran" -eq "$neg_expected" ]; then pass "every negative proof ran ($neg_ran of $neg_expected)"; else fail "negative proofs executed: $neg_ran, expected $neg_expected"; fi
[ "$failed" -eq 0 ]
