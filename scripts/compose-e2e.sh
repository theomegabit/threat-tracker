#!/usr/bin/env bash
# End-to-end proof for the Compose card. Uses a unique project and temporary
# config/secrets/certs so it cannot alter an operator's normal stack.

set -uo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-e2e-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-compose-e2e.XXXXXX") || exit 1
export BUILDX_CONFIG="$scratch/buildx"
passed=0
failed=0
compose=(docker compose -p "$project" --project-directory "$repo_root" -f "${TT_E2E_COMPOSE_FILE:-$repo_root/compose.yaml}")
curl_image='curlimages/curl:8.17.0@sha256:1501f7cbeae5e1669b57df757eae2ffa1530e143d957c46e2a60e37da93c7bf7'

pass() { passed=$((passed + 1)); printf 'PASS %s\n' "$1"; }
fail() { failed=$((failed + 1)); printf 'FAIL %s\n' "$1"; }
check() {
  label=$1
  shift
  if "$@"; then pass "$label"; else fail "$label"; fi
}

cleanup() {
  "${compose[@]}" down -v --remove-orphans >/dev/null 2>&1
  rc=$?
  if [ "$rc" -eq 0 ]; then pass 'cleanup isolated compose project and volume'; else fail 'cleanup isolated compose project and volume'; fi
  rm -rf "$scratch"
  printf '%s passed, %s failed\n' "$passed" "$failed"
  [ "$failed" -eq 0 ]
}
trap cleanup EXIT

mkdir -p "$scratch/config" "$scratch/secrets" "$scratch/certs"
cat >"$scratch/config/threattracker.yaml" <<'YAML'
server:
  bind_addr: 127.0.0.1
  port: 18443
YAML
chmod 0700 "$scratch/secrets"
TT_CONFIG_DIR="$scratch/config"
TT_CERTS_DIR="$scratch/certs"
export TT_CONFIG_DIR TT_CERTS_DIR
export TT_SECRETS_STORE="$scratch/secrets" TT_SECRETS_STAGE="$scratch/run-secrets"
export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="${TT_E2E_COMPOSE_FILE:-$repo_root/compose.yaml}"
export TT_CONFIG="$scratch/config/threattracker.yaml"
bind=$("$repo_root/scripts/read-bind.sh") || { fail 'read bind settings from throwaway config'; exit 1; }
TT_BIND_ADDR=${bind% *}
TT_PORT=${bind#* }
export TT_BIND_ADDR TT_PORT
pass "read bind settings from throwaway config ($TT_BIND_ADDR:$TT_PORT)"

if env TT_SECRETS_PROVIDER=file "$repo_root/scripts/init.sh" >/dev/null; then pass 'generate isolated startup secrets'; else fail 'generate isolated startup secrets'; exit 1; fi
if "${compose[@]}" build >/dev/null && "$repo_root/scripts/unlock.sh"; then pass 'build and start isolated stack'; else fail 'build and start isolated stack'; exit 1; fi

web_id=$("${compose[@]}" ps -q web 2>/dev/null)
worker_id=$("${compose[@]}" ps -q worker 2>/dev/null)
proxy_id=$("${compose[@]}" ps -q egress-proxy 2>/dev/null)
postgres_id=$("${compose[@]}" ps -q postgres 2>/dev/null)
migrate_id=$("${compose[@]}" ps -aq migrate 2>/dev/null)

ready=0
for _ in $(seq 1 90); do
  healthy=1
  for id in "$web_id" "$worker_id" "$proxy_id" "$postgres_id"; do
    [ -n "$id" ] || { healthy=0; continue; }
    state=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$id" 2>/dev/null || true)
    [ "$state" = healthy ] || healthy=0
  done
  migrate_status=$(docker inspect -f '{{.State.Status}}:{{.State.ExitCode}}' "$migrate_id" 2>/dev/null || true)
  if [ "$healthy" -eq 1 ] && [ "$migrate_status" = exited:0 ]; then ready=1; break; fi
  sleep 2
done
if [ "$ready" -eq 1 ]; then pass 'all long-running services healthy and migrate exited 0'; else
  fail 'all long-running services healthy and migrate exited 0'
  "${compose[@]}" ps
  # Public CI log: web logs the first-run setup token, so mask it.
  "${compose[@]}" logs --no-color --tail=60 2>&1 | redact || true
  exit 1
fi

# Prove the web process observes a valid hand edit and records its exact bytes.
last_seen_id=$(docker exec --user postgres "$postgres_id" psql -X -q -w -A -t -v ON_ERROR_STOP=1 -U postgres -d threattracker -c 'SELECT COALESCE(max(id), 0) FROM tt.config_versions')
marker="# compose-e2e audit $(date +%s)-$$"
printf '%s\n' "$marker" >>"$scratch/config/threattracker.yaml"
edited_hash=$(shasum -a 256 "$scratch/config/threattracker.yaml" | awk '{print $1}')
audit_ok=0
for _ in $(seq 1 20); do
  audit_count=$(docker exec --user postgres "$postgres_id" psql -X -q -w -A -t -v ON_ERROR_STOP=1 -U postgres -d threattracker -c "SELECT count(*) FROM tt.config_versions WHERE id > $last_seen_id AND origin = 'disk' AND file_hash = '$edited_hash'" 2>/dev/null) || audit_count=0
  [ "$audit_count" = 1 ] && { audit_ok=1; break; }
  sleep 0.5
done
audit_total=$(docker exec --user postgres "$postgres_id" psql -X -q -w -A -t -v ON_ERROR_STOP=1 -U postgres -d threattracker -c "SELECT count(*) FROM tt.config_versions WHERE id > $last_seen_id" 2>/dev/null) || audit_total=0
if [ "$audit_ok" -eq 1 ]; then sleep 1; audit_total=$(docker exec --user postgres "$postgres_id" psql -X -q -w -A -t -v ON_ERROR_STOP=1 -U postgres -d threattracker -c "SELECT count(*) FROM tt.config_versions WHERE id > $last_seen_id" 2>/dev/null) || audit_total=0; fi
if [ "$audit_ok" -eq 1 ] && [ "$audit_total" = 1 ]; then pass 'web records hand edit in config_versions'; else fail 'web records hand edit in config_versions'; fi

python3 - "$web_id" "$worker_id" "$proxy_id" "$postgres_id" "$migrate_id" "$project" "$scratch/config" "$scratch/secrets" "$scratch/certs" <<'PY' >"$scratch/inspect-results"
import json, subprocess, sys
import os
web, worker, proxy, postgres, migrate, project, config, secrets, certs = sys.argv[1:]
expected = {
  "web": (web, {"/config": (config, "rw"), "/certs": (certs, "ro"), "/run/secrets": ("volume", "rw")}, {"frontend", "backend"}, "unless-stopped"),
  "worker": (worker, {"/config": (config, "ro"), "/run/secrets": ("volume", "rw")}, {"backend", "egress"}, "unless-stopped"),
  "egress-proxy": (proxy, {"/config": (config, "ro")}, {"egress", "internet"}, "unless-stopped"),
  "postgres": (postgres, {"/var/lib/postgresql/data": ("volume", "rw"), "/run/secrets": ("volume", "rw")}, {"backend"}, "unless-stopped"),
  "migrate": (migrate, {"/run/secrets": ("volume", "rw")}, {"backend"}, "no"),
}
bad = 0
for name, (cid, mounts_expected, networks_expected, restart_expected) in expected.items():
  item = json.loads(subprocess.check_output(["docker", "inspect", cid]))[0]
  hc = item["HostConfig"]
  user = item["Config"].get("User", "")
  checks = [
    ("user non-root", bool(user and user not in {"0", "root", "0:0", "root:root"})),
    ("read_only", hc.get("ReadonlyRootfs") is True),
    ("cap_drop ALL", "ALL" in (hc.get("CapDrop") or [])),
    ("cap_add empty", not (hc.get("CapAdd") or [])),
    ("no-new-privileges", "no-new-privileges:true" in (hc.get("SecurityOpt") or [])),
    ("pids limit", (hc.get("PidsLimit") or 0) > 0),
    ("memory limit", (hc.get("Memory") or 0) > 0),
    ("cpus limit", (hc.get("NanoCpus") or 0) > 0),
  ]
  tmpfs = hc.get("Tmpfs") or {}
  checks.append(("/tmp tmpfs noexec", "/tmp" in tmpfs and "noexec" in tmpfs["/tmp"]))
  mounts = item.get("Mounts", [])
  by_dest = {m["Destination"]: m for m in mounts}
  exact = set(by_dest) == set(mounts_expected)
  for dest, (source, mode) in mounts_expected.items():
    mount = by_dest.get(dest)
    if not mount:
      exact = False; continue
    if source == "volume":
      exact = exact and mount["Type"] == "volume"
    else:
      exact = exact and mount["Type"] == "bind" and os.path.realpath(mount["Source"]) == os.path.realpath(source)
    exact = exact and mount["RW"] == (mode == "rw")
  checks.append(("mounts exact", exact))
  checks.append(("networks exact", set(item["NetworkSettings"]["Networks"]) == {project + "_" + n for n in networks_expected}))
  checks.append(("no docker.sock", all("docker.sock" not in m.get("Source", "") + m.get("Destination", "") for m in mounts)))
  checks.append(("restart policy", hc.get("RestartPolicy", {}).get("Name") == restart_expected))
  for label, ok in checks:
    print(("PASS " if ok else "FAIL ") + name + " " + label)
    bad += not ok
sys.exit(1 if bad else 0)
PY
while IFS= read -r line; do
  printf '%s\n' "$line"
  case "$line" in PASS\ *) passed=$((passed + 1)) ;; FAIL\ *) failed=$((failed + 1)) ;; esac
done <"$scratch/inspect-results"

probe() {
  label=$1; cid=$2; shift 2
  if docker run --rm --network "container:$cid" "$curl_image" "$@" >/dev/null 2>&1; then pass "$label"; else fail "$label"; fi
}
expect_proxy_denial() {
  label=$1; cid=$2; shift 2
  headers=$(docker run --rm --network "container:$cid" "$curl_image" -sS -o /dev/null -D - "$@" 2>/dev/null)
  if grep -Eiq '^HTTP/[^ ]+ 407([[:space:]]|$)' <<<"$headers" && grep -Eiq '^X-Smokescreen-Error:' <<<"$headers"; then pass "$label"; else fail "$label (expected proxy HTTP 407 with X-Smokescreen-Error)"; fi
}
if docker image inspect "$curl_image" >/dev/null 2>&1 || docker pull "$curl_image" >/dev/null 2>&1; then pass 'pinned curl image available'; else fail 'pinned curl image available'; exit 1; fi
expect_blocked() {
  label=$1; cid=$2; shift 2
  if docker run --rm --network "container:$cid" "$curl_image" "$@" >/dev/null 2>&1; then fail "$label"; else pass "$label"; fi
}
expect_blocked 'web outbound HTTPS denied' "$web_id" --noproxy '*' --max-time 8 https://example.com
expect_blocked 'web cannot reach egress proxy' "$web_id" --noproxy '*' --connect-timeout 3 http://egress-proxy:4750
dns_out=$(docker run --rm --network "container:$web_id" "$curl_image" -sv --max-time 5 https://example.com 2>&1)
dns_rc=$?
if { [ "$dns_rc" -eq 6 ] || [ "$dns_rc" -eq 28 ]; } && grep -Eiq 'Could not resolve|Resolving timed out' <<<"$dns_out"; then pass 'web external DNS lookup denied'; else fail 'web external DNS lookup denied'; fi
pg_out=$(docker run --rm --network "container:$web_id" "$curl_image" -sv --max-time 5 http://postgres:5432 2>&1)
pg_rc=$?
if { [ "$pg_rc" -eq 52 ] || [ "$pg_rc" -eq 56 ] || [ "$pg_rc" -eq 7 ]; } && ! grep -Eiq 'Could not resolve|Resolving timed out' <<<"$pg_out"; then pass 'web resolves postgres peer name'; else fail 'web resolves postgres peer name'; fi
expect_blocked 'worker direct outbound HTTPS denied' "$worker_id" --noproxy '*' --max-time 8 https://example.com
worker_proxy=$(docker run --rm --network "container:$worker_id" "$curl_image" -sS -o /dev/null -w '%{http_code}' -x http://egress-proxy:4750 --max-time 15 https://example.com 2>/dev/null || true)
if [ "$worker_proxy" = 200 ]; then pass 'worker HTTPS through proxy succeeds with HTTP 200'; else fail "worker HTTPS through proxy succeeds with HTTP 200 (status=$worker_proxy)"; fi

postgres_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$postgres_id")
proxy_name_out=$(docker run --rm --network "container:$proxy_id" "$curl_image" -sv --max-time 3 http://host.docker.internal:19999/ 2>&1)
if grep -Eiq 'Could not resolve|Resolving timed out' <<<"$proxy_name_out"; then host_target='http://0.250.250.254:19999/'; host_label='host.docker.internal unresolved in proxy netns; literal 0.250.250.254'; else host_target='http://host.docker.internal:19999/'; host_label='host.docker.internal:19999'; fi
for target in 'http://169.254.169.254/' 'http://10.0.0.1/' 'http://127.0.0.1:8443/' 'http://localhost:8443/' "http://$postgres_ip:5432/" "$host_target" 'http://0.1.2.3/' 'http://198.18.0.1/' 'http://240.0.0.1/' 'http://192.0.0.8/' 'http://[::ffff:127.0.0.1]/'; do
  label=$target
  [ "$target" = "$host_target" ] && label=$host_label
  expect_proxy_denial "proxy denies $label" "$worker_id" -x http://egress-proxy:4750 --connect-timeout 3 --max-time 6 "$target"
done

published=$(docker inspect "$web_id" "$worker_id" "$proxy_id" "$postgres_id" "$migrate_id" | python3 -c 'import json,sys; x=json.load(sys.stdin); port=sys.argv[1]; print(sum((p or {}).get("HostPort", "") == port and (p or {}).get("HostIp", "") == "127.0.0.1" for c in x for ps in (c["NetworkSettings"].get("Ports") or {}).values() if ps for p in ps))' "$TT_PORT")
port_count=$(docker inspect "$web_id" "$worker_id" "$proxy_id" "$postgres_id" "$migrate_id" | python3 -c 'import json,sys; x=json.load(sys.stdin); print(sum(len(ps or []) for c in x for ps in (c["NetworkSettings"].get("Ports") or {}).values()))')
if [ "$published" = 1 ] && [ "$port_count" = 1 ]; then pass "only published port is $TT_BIND_ADDR:$TT_PORT"; else fail "only published port is $TT_BIND_ADDR:$TT_PORT (matches=$published bindings=$port_count)"; fi
if curl --noproxy '*' -kfsS --max-time 5 "https://$TT_BIND_ADDR:$TT_PORT/healthz" >/dev/null 2>&1; then pass 'host TCP/HTTPS /healthz returns 200'; else fail 'host TCP/HTTPS /healthz returns 200'; fi
for port in 5432 4750 8081; do
  if nc -z -w 2 127.0.0.1 "$port" >/dev/null 2>&1; then fail "host port $port closed"; else pass "host port $port closed"; fi
done
