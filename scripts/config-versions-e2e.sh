#!/usr/bin/env bash
# End-to-end proof for config_versions using the real migrations and watcher.
set -euo pipefail

postgres_image='postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73'
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$root/scripts/redact.sh"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/tt-config-versions.XXXXXX")
container="tt-config-versions-$$"
volume="tt-config-versions-data-$$"
started=0
driver_pid=
passed=0
failed=0
cleanup() {
  status=$?
  if [ -n "$driver_pid" ]; then kill "$driver_pid" 2>/dev/null || true; wait "$driver_pid" 2>/dev/null || true; fi
  if [ "$started" -eq 1 ]; then docker rm -f "$container" >/dev/null 2>&1 || true; fi
  docker volume rm "$volume" >/dev/null 2>&1 || true
  rm -rf "$tmp"
  printf '%s passed, %s failed\n' "$passed" "$failed"
  exit "$status"
}
trap cleanup EXIT
pass() { passed=$((passed + 1)); printf 'PASS %s\n' "$1"; }
fail() { failed=$((failed + 1)); printf 'FAIL %s\n' "$1"; }

umask 077
mkdir -p "$tmp/secrets" "$tmp/initdb" "$tmp/host"
for role in tt_migrate tt_web tt_worker postgres; do openssl rand -hex 24 >"$tmp/secrets/db_${role}_password"; done
chmod 0755 "$tmp/secrets"; chmod 0644 "$tmp"/secrets/*
cp "$root/deploy/postgres/initdb/10-roles.sh" "$tmp/initdb/10-roles.sh"
cp "$root/deploy/postgres/pg_hba.conf" "$tmp/pg_hba.conf"
chmod 0755 "$tmp/initdb"; chmod 0644 "$tmp/initdb/10-roles.sh" "$tmp/pg_hba.conf"
cp "$tmp/secrets/db_tt_migrate_password" "$tmp/host/migrate-password"
cp "$tmp/secrets/db_tt_web_password" "$tmp/host/web-password"
chmod 0600 "$tmp/host"/*
docker rm -f -v "$container" >/dev/null 2>&1 || true
docker volume create "$volume" >/dev/null
docker run -d --name "$container" -p 127.0.0.1::5432 \
  -e POSTGRES_USER=postgres -e POSTGRES_DB=threattracker \
  -e POSTGRES_PASSWORD_FILE=/run/secrets/db_postgres_password \
  -v "$tmp/initdb:/docker-entrypoint-initdb.d:ro" -v "$tmp/pg_hba.conf:/etc/postgresql/pg_hba.conf:ro" \
  -v "$tmp/secrets:/run/secrets:ro" -v "$volume:/var/lib/postgresql/data" "$postgres_image" \
  -c hba_file=/etc/postgresql/pg_hba.conf -c password_encryption=scram-sha-256 >/dev/null
started=1
mapping=$(docker port "$container" 5432/tcp | head -n 1)
case "$mapping" in 127.0.0.1:*) port=${mapping##*:} ;; *) echo "not loopback mapped: $mapping" >&2; exit 1 ;; esac
export TT_DB_HOST=127.0.0.1 TT_DB_PORT="$port" TT_DB_NAME=threattracker TT_DB_USER=tt_migrate TT_DB_PASSWORD_FILE="$tmp/host/migrate-password"
ready=0
for _ in $(seq 1 90); do
  if docker exec --user postgres "$container" pg_isready -q -U postgres -d threattracker; then ready=1; break; fi
  sleep 1
done
[ "$ready" -eq 1 ] || { docker logs "$container" 2>&1 | redact >&2; exit 1; }
migrated=0
for _ in $(seq 1 60); do
  if (cd "$root" && go run ./cmd/threattracker migrate) >"$tmp/migrate.log" 2>&1; then
    cat "$tmp/migrate.log"
    migrated=1
    break
  fi
  sleep 1
done
if [ "$migrated" -ne 1 ]; then cat "$tmp/migrate.log" >&2; echo 'config-versions-e2e: migrations did not complete'; exit 1; fi

super_psql() { docker exec -i --user postgres "$container" psql -X -q -w -A -t -v ON_ERROR_STOP=1 -U postgres -d threattracker -f -; }
row_count() {
  local since=$1 origin=${2:-} hash=${3:-}
  if [ -n "$origin" ]; then printf "SELECT count(*) FROM tt.config_versions WHERE id > %s AND origin = '%s' AND file_hash = '%s';\n" "$since" "$origin" "$hash" | super_psql
  else printf 'SELECT count(*) FROM tt.config_versions WHERE id > %s;\n' "$since" | super_psql; fi
}
row_actor() { printf 'SELECT actor FROM tt.config_versions WHERE id > %s ORDER BY id;\n' "$1" | super_psql; }
row_hashes() { printf 'SELECT file_hash FROM tt.config_versions WHERE id > %s ORDER BY id;\n' "$1" | super_psql; }
row_origins() { printf 'SELECT origin FROM tt.config_versions WHERE id > %s ORDER BY id;\n' "$1" | super_psql; }
watermark() { printf 'SELECT COALESCE(max(id),0) FROM tt.config_versions;\n' | super_psql; }
wait_rows() { local since=$1 want=$2 origin=$3 hash=$4 limit=${5:-80}; for _ in $(seq 1 "$limit"); do [ "$(row_count "$since" "$origin" "$hash")" = "$want" ] && return 0; sleep 0.1; done; return 1; }

file="$tmp/threattracker.yaml"
cp "$root/config/threattracker.example.yaml" "$file"
mkfifo "$tmp/commands"
: >"$tmp/events"
export TT_CONFIG_E2E_DB=1 TT_DB_USER=tt_web TT_DB_PASSWORD_FILE="$tmp/host/web-password"
(cd "$root" && go build -o "$tmp/config-e2e" ./cmd/config-e2e) || { echo 'config-versions-e2e: driver build failed' >&2; exit 1; }
"$tmp/config-e2e" -poll 200ms "$file" <"$tmp/commands" >"$tmp/events" 2>"$tmp/driver.err" &
driver_pid=$!
exec 3>"$tmp/commands"
ready=0
for _ in $(seq 1 100); do if grep -qF '"type":"ready"' "$tmp/events"; then ready=1; break; fi; sleep 0.1; done
[ "$ready" -eq 1 ] || { cat "$tmp/driver.err" >&2; fail 'config driver ready'; exit 1; }
pass 'config driver ready'

before=$(watermark)
printf 'set retention.items 90d\n' >&3
ok=0
for _ in $(seq 1 100); do file_hash=$(shasum -a 256 "$file" | awk '{print $1}'); [ "$(row_count "$before" ui "$file_hash")" = 1 ] && { ok=1; break; }; sleep 0.1; done
sleep 1
if [ "$ok" -eq 1 ] && [ "$(row_count "$before")" = 1 ] && [ "$(row_actor "$before")" = ui ]; then pass 'UI save writes exactly one ui row with actor ui and the file hash'; else
  fail 'UI save writes exactly one ui row with actor ui and the file hash'
  printf 'UI diagnostic: watermark=%s rows=%s actor=%s file_hash=%s\n' "$before" "$(row_count "$before")" "$(row_actor "$before")" "$file_hash"
  printf 'SELECT id, actor, origin, file_hash FROM tt.config_versions ORDER BY id DESC LIMIT 5;\n' | super_psql || true
fi

before_race=$(watermark)
race_hashes=
for value in 91d 92d 93d 94d 95d; do
  printf 'set retention.items %s\n' "$value" >&3
  race_hash=
  for _ in $(seq 1 100); do
    race_hash=$(shasum -a 256 "$file" | awk '{print $1}')
    [ "$(row_count "$before_race" ui "$race_hash")" -ge 1 ] && break
    sleep 0.1
  done
  race_hashes="${race_hashes}${race_hash} "
done
sleep 1
expected_hashes=$(printf '%s' "$race_hashes" | tr ' ' '\n' | sed '/^$/d')
expected_origins=$(printf 'ui\nui\nui\nui\nui')
if [ "$(row_count "$before_race")" = 5 ] && [ "$(row_origins "$before_race")" = "$expected_origins" ] && [ "$(row_hashes "$before_race")" = "$expected_hashes" ]; then
  pass 'five consecutive UI saves each write one ui row matching the saved file hash'
else
  fail 'five consecutive UI saves each write one ui row matching the saved file hash'
  printf 'UI race diagnostic: watermark=%s rows=%s expected hashes:\n%s\nactual hashes:\n%s\n' "$before_race" "$(row_count "$before_race")" "$expected_hashes" "$(row_hashes "$before_race")"
fi

before=$(watermark)
perl -pi -e 's/^  items: .*/  items: 45d/' "$file"
file_hash=$(shasum -a 256 "$file" | awk '{print $1}')
if wait_rows "$before" 1 disk "$file_hash"; then sleep 1; fi
if [ "$(row_count "$before")" = 1 ] && [ "$(row_actor "$before")" = disk ]; then pass 'hand edit writes exactly one disk row with actor disk and the file hash'; else fail 'hand edit writes exactly one disk row with actor disk and the file hash'; fi

before=$(watermark)
valid_before_invalid=$(shasum -a 256 "$file" | awk '{print $1}')
perl -pi -e 's/^  items: .*/  items: 30x/' "$file"
invalid_hash=$(shasum -a 256 "$file" | awk '{print $1}')
invalid_short=$(printf '%s' "$invalid_hash" | cut -c1-12)
invalid_seen=0
for _ in $(seq 1 100); do
  if awk -v hash="$invalid_short" 'index($0, "\"hash\":\"" hash "\"") && index($0, "\"valid\":false") { found=1 } END { exit !found }' "$tmp/events"; then invalid_seen=1; break; fi
  sleep 0.1
done
sleep 1.2
if [ "$invalid_seen" -eq 1 ] && [ "$invalid_hash" != "$valid_before_invalid" ] && [ "$(shasum -a 256 "$file" | awk '{print $1}')" = "$invalid_hash" ] && [ "$(row_count "$before")" = 0 ]; then pass 'invalid hand edit emits an invalid event and writes no config_versions row'; else fail 'invalid hand edit emits an invalid event and writes no config_versions row'; fi

before=$(watermark)
perl -pi -e 's/^  items: .*/  items: 45d/' "$file"
file_hash=$(shasum -a 256 "$file" | awk '{print $1}')
if wait_rows "$before" 1 disk "$file_hash"; then sleep 1; fi
if [ "$(row_count "$before")" = 1 ] && [ "$(row_actor "$before")" = disk ]; then pass 'restoring a valid config writes one disk row'; else fail 'restoring a valid config writes one disk row'; fi

before=$(watermark)
docker stop "$container" >/dev/null
docker rm "$container" >/dev/null
started=0
perl -pi -e 's/^  items: .*/  items: 60d/' "$file"
file_hash=$(shasum -a 256 "$file" | awk '{print $1}')
sleep 0.7
docker run -d --name "$container" -p "127.0.0.1:$port:5432" \
  -e POSTGRES_USER=postgres -e POSTGRES_DB=threattracker \
  -e POSTGRES_PASSWORD_FILE=/run/secrets/db_postgres_password \
  -v "$tmp/initdb:/docker-entrypoint-initdb.d:ro" -v "$tmp/pg_hba.conf:/etc/postgresql/pg_hba.conf:ro" \
  -v "$tmp/secrets:/run/secrets:ro" -v "$volume:/var/lib/postgresql/data" "$postgres_image" \
  -c hba_file=/etc/postgresql/pg_hba.conf -c password_encryption=scram-sha-256 >/dev/null
started=1
for _ in $(seq 1 90); do if docker exec --user postgres "$container" pg_isready -q -U postgres -d threattracker; then break; fi; sleep 1; done
if wait_rows "$before" 1 disk "$file_hash" 300; then sleep 1; fi
if [ "$(row_count "$before")" = 1 ] && [ "$(row_actor "$before")" = disk ]; then pass 'database outage queues and writes the hand edit once after recovery'; else
  fail 'database outage queues and writes the hand edit once after recovery'
  printf 'outage diagnostic: watermark=%s rows=%s hash=%s\n' "$before" "$(row_count "$before")" "$file_hash"
  printf 'SELECT id, actor, origin, file_hash FROM tt.config_versions ORDER BY id DESC LIMIT 5;\n' | super_psql || true
  cat "$tmp/events" >&2
  cat "$tmp/driver.err" >&2
fi

printf 'quit\n' >&3
exec 3>&-
wait "$driver_pid" || true
driver_pid=
if [ "$failed" -ne 0 ]; then exit 1; fi
