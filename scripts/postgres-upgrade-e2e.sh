#!/usr/bin/env bash
# Prove that a database created on the previous postgres base image opens on
# the current image: same rows, indexes intact (amcheck), writes work.
#
# Usage: postgres-upgrade-e2e.sh [IMAGE]   (default: build deploy/postgres)
set -euo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# The base that v0.1.0 was built on.
old='postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73'
name=tt-pgupgrade-$$
new=${1:-}
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"

cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker volume rm "$name" >/dev/null 2>&1 || true
  [ -n "${1:-}" ] && docker image rm "$name:new" >/dev/null 2>&1
  return 0
}
trap 'cleanup ${built:-}' EXIT

built=
if [ -z "$new" ]; then
  docker build -q -t "$name:new" "$repo_root/deploy/postgres" >/dev/null
  new=$name:new built=1
fi

fail() { echo "FAIL $1" >&2; docker logs "$name" 2>&1 | tail -n 20 | redact >&2; exit 1; }
sql() { docker exec "$name" psql -v ON_ERROR_STOP=1 -U postgres -tAqc "$1"; }
wait_ready() { # pg_isready arguments
  local i
  for ((i = 0; i < 120; i++)); do
    docker exec "$name" pg_isready -q -U postgres "$@" && return 0
    sleep 1
  done
  fail 'postgres did not become ready'
}
# Lookups forced through the indexes, on the default and on an ICU collation.
fingerprint() {
  sql "set enable_seqscan = off;
       select count(*), md5(string_agg(a, ',' order by a)) from t where a > '';
       select count(*), md5(string_agg(b, ',' order by b)) from t where b > ''"
}

docker volume create "$name" >/dev/null
# Trust auth: a throwaway database with no network.
docker run -d --name "$name" --network none -e POSTGRES_HOST_AUTH_METHOD=trust \
  -v "$name:/var/lib/postgresql/data" "$old" >/dev/null
wait_ready -h 127.0.0.1
old_alpine=$(docker exec "$name" cat /etc/alpine-release)
sql "create extension amcheck;
     create table t (a text primary key, b text collate \"und-x-icu\" not null);
     insert into t select md5(g::text) || chr(233), chr(192 + g % 60) || md5(g::text) from generate_series(1, 20000) g;
     create index t_b on t (b)"
before=$(fingerprint)
docker stop "$name" >/dev/null
docker rm "$name" >/dev/null

# The image's own entrypoint, user and server options, as compose.yaml runs it.
docker run -d --name "$name" --network none --user 70:70 -v "$name:/var/lib/postgresql/data" \
  "$new" -c hba_file=/etc/postgresql/pg_hba.conf >/dev/null
wait_ready
new_alpine=$(docker exec "$name" cat /etc/alpine-release)
echo "upgrade: Alpine $old_alpine -> $new_alpine on $(docker exec "$name" uname -m)"

[ "$(fingerprint)" = "$before" ] || fail 'rows read through the indexes differ after the upgrade'
echo 'PASS same rows through both indexes'
sql "select bt_index_check('t_pkey', true), bt_index_check('t_b', true)" >/dev/null || fail 'amcheck found a damaged index'
echo 'PASS amcheck: both indexes are consistent'
sql "insert into t values ('new', 'new')" >/dev/null && [ "$(sql "select 1 from t where a = 'new'")" = 1 ] || fail 'cannot write after the upgrade'
echo 'PASS writes work'
changed=$(sql "select collname || ' ' || collversion || ' -> ' || pg_collation_actual_version(oid) from pg_collation
               where collversion is distinct from pg_collation_actual_version(oid) order by 1 limit 5")
echo "collations whose version changed (see docs/postgres-upgrades.md): ${changed:-none}"
