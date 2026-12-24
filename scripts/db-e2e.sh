#!/usr/bin/env bash
# End-to-end proof for the P1 database card (design §3, §4.1, §4.2, §13).
#
# Starts a throwaway postgres:17-alpine with the real deploy/postgres init
# script and pg_hba.conf, applies the migrations with a freshly built
# `threattracker migrate` over SCRAM-authenticated TCP, then asserts the
# role grants with psql as each role. Every psql error is printed verbatim:
# they are the card's evidence.
#
# Usage: scripts/db-e2e.sh [--roles-only]
#
#   --roles-only  only prove the init script and pg_hba.conf (roles exist with
#                 SCRAM passwords, a wrong-password TCP login fails). Used while
#                 the schema and migrate jobs are still in flight; the full run
#                 is the card's Done-when check.
#
# Passwords are generated at runtime into a temp dir and never printed. The
# secret files and the initdb copy are deliberately world-readable (0644 in
# 0755 dirs) so the container's postgres user (uid 70) can read them from the
# mounted /run/secrets and /docker-entrypoint-initdb.d on Linux Docker, where a
# bind mount preserves the host's modes and the temp dir is created 0700 by
# mktemp + umask 077; they are throwaway and never committed. The container and
# the temp dir are removed on exit.
#
# Requires: docker, openssl, go, perl.

set -euo pipefail

# postgres:17-alpine, pinned by digest. Resolved 2026-12-06 with the Docker Hub
# token flow:
#   token=$(curl -fsSL "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/postgres:pull" | jq -r .token)
#   curl -fsSI -H "Authorization: Bearer $token" \
#     -H "Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json" \
#     https://registry-1.docker.io/v2/library/postgres/manifests/17-alpine
# and confirmed with `docker buildx imagetools inspect postgres:17-alpine`.
# Never run a floating tag.
postgres_image="postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73"

db_name=threattracker
container="tt-p1db-e2e-$$"

roles_only=0
for arg in "$@"; do
  case "$arg" in
    --roles-only) roles_only=1 ;;
    -h | --help)
      printf 'usage: %s [--roles-only]\n' "$0"
      exit 0
      ;;
    *)
      printf 'db-e2e: unknown argument %s (want --roles-only)\n' "$arg" >&2
      exit 2
      ;;
  esac
done

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"

for tool in docker openssl; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf 'db-e2e: %s is required\n' "$tool" >&2
    exit 1
  fi
done
if [ "$roles_only" -eq 0 ] && ! command -v go >/dev/null 2>&1; then
  printf 'db-e2e: go is required for the full run (use --roles-only to skip the binary)\n' >&2
  exit 1
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/tt-p1db-e2e.XXXXXX") || exit 1
container_started=0

cleanup() {
  local status=$?
  if [ "$container_started" -eq 1 ]; then
    docker rm --force --volumes "$container" >/dev/null 2>&1 || true
  fi
  rm -rf -- "$tmp"
  exit "$status"
}
trap cleanup EXIT

pass_count=0
fail_count=0

record_pass() {
  pass_count=$((pass_count + 1))
  printf 'PASS  %s\n' "$1"
}

record_fail() {
  fail_count=$((fail_count + 1))
  printf 'FAIL  %s\n' "$1"
}

# ── Fixtures ──────────────────────────────────────────────────────────────

# Test-only secrets. They are random passwords for a throwaway container that is
# removed on exit and are never committed, so they are deliberately world-
# readable (files 0644 in a 0755 dir): postgres runs as uid 70 inside the
# container and must be able to read them from the mounted /run/secrets on Linux
# Docker, where a bind mount preserves the host's file modes. A real deployment
# mounts these 0400/0440 instead (see the dsn.go note).
umask 077

mkdir -p "$tmp/secrets" "$tmp/initdb" "$tmp/host"
openssl rand -hex 24 >"$tmp/secrets/db_tt_migrate_password"
openssl rand -hex 24 >"$tmp/secrets/db_tt_web_password"
openssl rand -hex 24 >"$tmp/secrets/db_tt_worker_password"
openssl rand -hex 24 >"$tmp/secrets/db_postgres_password"
chmod 0755 "$tmp/secrets"
chmod 0644 "$tmp"/secrets/db_*_password

# The migrate command runs on the host (not in the container) and reads
# TT_DB_PASSWORD_FILE through dsn.go, which rejects world-readable files. The
# mounted secret above must stay 0644 for the container's uid 70, so the host
# gets a private 0600 copy of just the migrate password to connect with.
cp "$tmp/secrets/db_tt_migrate_password" "$tmp/host/db_tt_migrate_password"
chmod 0600 "$tmp/host/db_tt_migrate_password"

# Copy the init script so the mounted copy is readable whatever the checkout's
# modes are, and mount the real pg_hba.conf read-only. Like the secrets above,
# the dir and the script are made world-readable: postgres:17-alpine's
# docker-entrypoint sources *.sh as uid 70, and on Linux Docker a bind mount
# keeps the host's modes, so the 0700 dir created under umask 077 would not be
# listable inside the container.
cp "$repo_root/deploy/postgres/initdb/10-roles.sh" "$tmp/initdb/10-roles.sh"
cp "$repo_root/deploy/postgres/pg_hba.conf" "$tmp/pg_hba.conf"
chmod 0755 "$tmp/initdb"
chmod 0644 "$tmp/initdb/10-roles.sh"
chmod 0644 "$tmp/pg_hba.conf"

# ── psql helpers ──────────────────────────────────────────────────────────

# The single-quoted script runs inside the container: the dollars are expanded
# there, not here. The password is read from the mounted secret inside the
# container, so it never appears in a host argv.
# shellcheck disable=SC2016
psql_role_script='
  PGPASSWORD=$(cat "/run/secrets/db_${TT_ROLE}_password")
  export PGPASSWORD
  exec psql -X -q -w -v ON_ERROR_STOP=1 -h 127.0.0.1 -p 5432 \
    -U "$TT_ROLE" -d "$TT_DBNAME" -f -
'

# role_psql ROLE: run psql as ROLE over TCP (SCRAM) with the SQL from stdin.
role_psql() {
  docker exec --interactive \
    --env "TT_ROLE=$1" \
    --env "TT_DBNAME=$db_name" \
    "$container" sh -c "$psql_role_script"
}

# super_psql: run psql as the postgres superuser over the local socket (peer).
super_psql() {
  docker exec --interactive --user postgres \
    "$container" psql -X -q -w -A -t -v ON_ERROR_STOP=1 \
    -U postgres -d "$db_name" -f -
}

# expect_denied LABEL ROLE SQL WANT: the statement must fail with WANT, a fixed
# string such as "permission denied for table items". Requiring the table name
# keeps a schema-level denial (missing USAGE) from passing as a table grant.
expect_denied() {
  local label=$1 role=$2 sql=$3 want=$4 out status=0
  printf '\n--- %s (psql as %s over TCP)\n%s\n' "$label" "$role" "$sql"
  out=$(printf '%s\n' "$sql" | role_psql "$role" 2>&1) || status=$?
  printf '%s\n' "$out"
  if [ "$status" -eq 0 ]; then
    record_fail "$label: statement was allowed"
  elif ! grep -qiF "$want" <<<"$out"; then
    record_fail "$label: failed, but not with '$want'"
  else
    record_pass "$label: $(grep -iF -m1 "$want" <<<"$out")"
  fi
}

# expect_ok LABEL ROLE SQL [WANT]: the statement must succeed. When WANT is
# provided, the output must contain it as well (for SELECT/data assertions).
expect_ok() {
  local label=$1 role=$2 sql=$3 want=${4:-} out status=0
  printf '\n--- %s (psql as %s over TCP)\n%s\n' "$label" "$role" "$sql"
  out=$(printf '%s\n' "$sql" | role_psql "$role" 2>&1) || status=$?
  printf '%s\n' "$out"
  if [ "$status" -eq 0 ]; then
    if [ -n "$want" ] && ! grep -Fq -- "$want" <<<"$out"; then
      record_fail "$label: succeeded, but output did not contain '$want'"
    else
      record_pass "$label"
    fi
  else
    record_fail "$label: psql exited $status"
  fi
}

# ── Start Postgres ────────────────────────────────────────────────────────

docker rm --force --volumes "$container" >/dev/null 2>&1 || true
docker run --detach \
  --name "$container" \
  --publish 127.0.0.1::5432 \
  --env POSTGRES_USER=postgres \
  --env POSTGRES_DB="$db_name" \
  --env POSTGRES_PASSWORD_FILE=/run/secrets/db_postgres_password \
  --volume "$tmp/initdb:/docker-entrypoint-initdb.d:ro" \
  --volume "$tmp/pg_hba.conf:/etc/postgresql/pg_hba.conf:ro" \
  --volume "$tmp/secrets:/run/secrets:ro" \
  "$postgres_image" \
  -c hba_file=/etc/postgresql/pg_hba.conf \
  -c password_encryption=scram-sha-256 >/dev/null
container_started=1

# The published port must be loopback-only; the TCP probe doubles as the
# readiness check because the init server is socket-only.
mapping=$(docker port "$container" 5432/tcp | head -n 1)
case "$mapping" in
  127.0.0.1:*) port=${mapping##*:} ;;
  *)
    printf 'db-e2e: port mapping %q is not loopback-only\n' "$mapping" >&2
    exit 1
    ;;
esac

ready=0
for _ in $(seq 1 90); do
  if printf 'SELECT 1;\n' | role_psql tt_migrate >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  printf 'db-e2e: Postgres did not accept a tt_migrate login in 90s; logs:\n' >&2
  docker logs --tail 100 "$container" 2>&1 | redact >&2 || true
  exit 1
fi
printf 'Postgres is ready on 127.0.0.1:%s (container %s)\n' "$port" "$container"

# ── Role and pg_hba proof (always) ────────────────────────────────────────

printf '\n=== Roles and password storage ===\n'
scram_out=$(super_psql <<'SQL'
SELECT rolname, rolpassword LIKE 'SCRAM-SHA-256%'
FROM pg_authid
WHERE rolname IN ('tt_migrate', 'tt_web', 'tt_worker')
ORDER BY rolname;
SQL
)
printf '%s\n' "$scram_out"
scram_true=$(printf '%s\n' "$scram_out" | grep -c '|t$' || true)
if [ "$scram_true" -eq 3 ]; then
  record_pass "all three roles have SCRAM-SHA-256 password verifiers"
else
  record_fail "expected 3 SCRAM-SHA-256 verifiers, found $scram_true"
fi

printf '\n=== A wrong password must fail over TCP ===\n'
wrong_status=0
wrong_out=$(printf 'SELECT 1;\n' | docker exec --interactive \
  --env PGPASSWORD=tt-p1db-e2e-not-the-password \
  "$container" psql -X -q -w -v ON_ERROR_STOP=1 \
  -h 127.0.0.1 -p 5432 -U tt_web -d "$db_name" 2>&1) || wrong_status=$?
printf '%s\n' "$wrong_out"
if [ "$wrong_status" -eq 0 ]; then
  record_fail "a wrong password logged in"
elif ! grep -qi 'password authentication failed' <<<"$wrong_out"; then
  record_fail "a wrong password failed, but not with 'password authentication failed'"
else
  record_pass "a wrong password is rejected over TCP"
fi

printf '\n=== tt_migrate must have no CREATE on the database ===\n'
migrate_create=$(super_psql <<'SQL'
SELECT has_database_privilege('tt_migrate', current_database(), 'CREATE');
SQL
)
printf '%s\n' "$migrate_create"
if [ "$migrate_create" = "f" ]; then
  record_pass "tt_migrate has no CREATE on the database"
else
  record_fail "tt_migrate still has CREATE on the database"
fi

printf '\n=== tt_web and tt_worker must have no CREATE on schema tt ===\n'
schema_create=$(super_psql <<'SQL'
SELECT rolname, has_schema_privilege(rolname, 'tt', 'CREATE')
FROM pg_roles
WHERE rolname IN ('tt_web', 'tt_worker')
ORDER BY rolname;
SQL
)
printf '%s\n' "$schema_create"
schema_create_false=$(printf '%s\n' "$schema_create" | grep -c '|f$' || true)
if [ "$schema_create_false" -eq 2 ]; then
  record_pass "tt_web and tt_worker have no CREATE on schema tt"
else
  record_fail "expected 2 roles without CREATE on schema tt, found $schema_create_false"
fi

printf '\n=== pg_trgm must live in schema tt ===\n'
trgm_schema=$(super_psql <<'SQL'
SELECT n.nspname = 'tt'
FROM pg_extension e
JOIN pg_namespace n ON n.oid = e.extnamespace
WHERE e.extname = 'pg_trgm';
SQL
)
printf '%s\n' "$trgm_schema"
if [ "$trgm_schema" = "t" ]; then
  record_pass "pg_trgm is installed in schema tt"
else
  record_fail "pg_trgm is not installed in schema tt"
fi

if [ "$roles_only" -eq 1 ]; then
  printf '\nRoles-only run: the full card proof (migrations + grants) is pending.\n'
else
  # ── Build and migrate ───────────────────────────────────────────────────

  migrations_dir="$repo_root/internal/db/migrations"
  if ! compgen -G "$migrations_dir/*.sql" >/dev/null 2>&1; then
    printf '\ndb-e2e: %s has no *.sql migrations yet, so the card proof cannot run.\n' "$migrations_dir" >&2
    printf 'db-e2e: re-run once the schema job has landed (or use --roles-only).\n' >&2
    exit 1
  fi

  printf '\n=== Build threattracker ===\n'
  mkdir -p "$tmp/bin"
  build_cmd=(go build -trimpath -ldflags "-s -w -X main.version=db-e2e")
  # An empty overlay is valid; the stub is only added when the UI was not built.
  printf '{"Replace":{}}\n' >"$tmp/overlay.json"
  if ! compgen -G "$repo_root/web/dist/*" >/dev/null 2>&1; then
    # web/dist is a git-ignored build artifact. The migrate path never serves
    # it, so a one-file stub via -overlay keeps go build working without npm.
    printf '<!doctype html><title>db-e2e</title>\n' >"$tmp/dist-index.html"
    printf '{"Replace":{"%s":"%s"}}\n' \
      "$repo_root/web/dist/index.html" "$tmp/dist-index.html" >"$tmp/overlay.json"
  fi
  (cd "$repo_root" && CGO_ENABLED=0 "${build_cmd[@]}" -overlay "$tmp/overlay.json" \
    -o "$tmp/bin/threattracker" ./cmd/threattracker)
  printf 'built %s\n' "$tmp/bin/threattracker"

  printf '\n=== threattracker migrate (first run, as tt_migrate) ===\n'
  export TT_DB_HOST=127.0.0.1
  export TT_DB_PORT="$port"
  export TT_DB_NAME="$db_name"
  export TT_DB_USER=tt_migrate
  export TT_DB_PASSWORD_FILE="$tmp/host/db_tt_migrate_password"
  export TT_DB_SSLMODE=disable

  migrate_status=0
  (cd "$repo_root" && "$tmp/bin/threattracker" migrate) \
    >"$tmp/migrate-1.log" 2>&1 || migrate_status=$?
  cat "$tmp/migrate-1.log"
  if [ "$migrate_status" -ne 0 ]; then
    record_fail "threattracker migrate exited $migrate_status"
  else
    record_pass "threattracker migrate applied the migrations"
  fi

  # goose keeps its ledger at tt.goose_db_version (D2 contract).
  goose_present=$(super_psql <<'SQL'
SELECT to_regclass('tt.goose_db_version') IS NOT NULL;
SQL
)
  if [ "$goose_present" != "t" ]; then
    record_fail "tt.goose_db_version does not exist after the first migrate"
    printf '\n%d passed, %d failed\n' "$pass_count" "$fail_count"
    exit 1
  fi

  goose_stats() {
    super_psql <<'SQL'
SELECT count(*) || '|' || coalesce(max(version_id), 0)
FROM tt.goose_db_version
WHERE is_applied;
SQL
  }

  before=$(goose_stats)
  printf 'goose (applied|max version) before the second run: %s\n' "$before"

  printf '\n=== threattracker migrate (second run, must be a no-op) ===\n'
  second_status=0
  (cd "$repo_root" && "$tmp/bin/threattracker" migrate) \
    >"$tmp/migrate-2.log" 2>&1 || second_status=$?
  cat "$tmp/migrate-2.log"
  after=$(goose_stats)
  printf 'goose (applied|max version) after the second run: %s\n' "$after"
  if [ "$second_status" -ne 0 ]; then
    record_fail "the second threattracker migrate exited $second_status"
  elif [ "$before" != "$after" ]; then
    record_fail "the second run changed the goose ledger ($before -> $after)"
  else
    record_pass "the second migrate run was a no-op (exit 0, ledger unchanged)"
  fi

  # ── Grant assertions ────────────────────────────────────────────────────

  expect_denied "tt_web INSERT into tt.items" tt_web \
    'INSERT INTO tt.items DEFAULT VALUES;' 'permission denied for table items'

  expect_denied "tt_worker SELECT tt.users" tt_worker \
    'SELECT * FROM tt.users LIMIT 1;' 'permission denied for table users'

  expect_denied "tt_worker INSERT into tt.sessions" tt_worker \
    'INSERT INTO tt.sessions DEFAULT VALUES;' 'permission denied for table sessions'

  expect_denied "tt_worker SELECT tt.webauthn_credentials" tt_worker \
    'SELECT * FROM tt.webauthn_credentials LIMIT 1;' 'permission denied for table webauthn_credentials'

  # Column names are not part of the contract, so pick a real, non-generated
  # one from the catalog and run the UPDATE through \gexec.
  audit_log_update=$(cat <<'SQL'
SELECT format('UPDATE tt.audit_log SET %I = %I', a.attname, a.attname)
FROM pg_attribute a
WHERE a.attrelid = 'tt.audit_log'::regclass
  AND a.attnum > 0
  AND NOT a.attisdropped
  AND a.attgenerated = ''
  AND a.attidentity = ''
ORDER BY a.attnum
LIMIT 1
\gexec
SQL
  )
  expect_denied "tt_web UPDATE tt.audit_log" tt_web "$audit_log_update" \
    'permission denied for table audit_log'

  expect_ok "tt_worker EXECUTE tt.retention_delete_items('1 year')" tt_worker \
    "SELECT tt.retention_delete_items('1 year');"

  # ── S6: column-level grants, config_versions, partitions, retention ──────

  expect_ok "tt_web UPDATE tt.ioc_hits.seen (the one allowed write)" tt_web \
    'UPDATE tt.ioc_hits SET seen = true WHERE false;'
  expect_denied "tt_web UPDATE tt.ioc_hits.kind" tt_web \
    "UPDATE tt.ioc_hits SET kind = 'lookup-change' WHERE false;" \
    'permission denied for table ioc_hits'

  expect_ok "tt_worker UPDATE tt.tracked_iocs (last_checked_at, changed_at)" tt_worker \
    'UPDATE tt.tracked_iocs SET last_checked_at = now(), changed_at = now() WHERE false;'
  expect_denied "tt_worker UPDATE tt.tracked_iocs.notes" tt_worker \
    "UPDATE tt.tracked_iocs SET notes = 'x' WHERE false;" \
    'permission denied for table tracked_iocs'

  expect_denied "tt_worker SELECT tt.audit_log" tt_worker \
    'SELECT * FROM tt.audit_log LIMIT 1;' 'permission denied for table audit_log'

  expect_denied "tt_web SELECT tt.config_versions" tt_web \
    'SELECT * FROM tt.config_versions LIMIT 1;' 'permission denied for table config_versions'
  expect_denied "tt_web UPDATE tt.config_versions" tt_web \
    "UPDATE tt.config_versions SET diff = 'x' WHERE false;" \
    'permission denied for table config_versions'
  expect_denied "tt_web DELETE tt.config_versions" tt_web \
    'DELETE FROM tt.config_versions WHERE false;' 'permission denied for table config_versions'
  expect_ok "tt_web INSERT into tt.config_versions" tt_web \
    "INSERT INTO tt.config_versions (actor, origin, file_hash) VALUES ('e2e-web', 'ui', 'e2e');"

  expect_denied "tt_worker SELECT tt.config_versions" tt_worker \
    'SELECT * FROM tt.config_versions LIMIT 1;' 'permission denied for table config_versions'
  expect_denied "tt_worker UPDATE tt.config_versions" tt_worker \
    "UPDATE tt.config_versions SET diff = 'x' WHERE false;" \
    'permission denied for table config_versions'
  expect_denied "tt_worker DELETE tt.config_versions" tt_worker \
    'DELETE FROM tt.config_versions WHERE false;' 'permission denied for table config_versions'
  expect_ok "tt_worker INSERT into tt.config_versions" tt_worker \
    "INSERT INTO tt.config_versions (actor, origin, file_hash) VALUES ('e2e-worker', 'ui', 'e2e');"

  expect_ok "tt_worker ensure_item_partitions restores caller lock_timeout" tt_worker \
    'BEGIN; SELECT tt.ensure_item_partitions(1); SHOW lock_timeout; COMMIT;' '0'

  # A partition created by ensure_item_partitions is reachable through the
  # parent tt.items (all app access does this) but not directly.
  expect_ok "tt_worker INSERT into tt.items (routes to a monthly partition)" tt_worker \
    "INSERT INTO tt.items (source_id, url_hash, content_hash, title, title_norm) VALUES ('e2e-partition', '', '', 'partition reachability', 'partition reachability');"
  expect_ok "tt_web SELECT the item through the parent tt.items" tt_web \
    "SELECT source_id FROM tt.items WHERE source_id = 'e2e-partition';" \
    'e2e-partition'

  part_name=$(super_psql <<'SQL'
SELECT c.relname
FROM pg_catalog.pg_inherits inh
JOIN pg_catalog.pg_class c ON c.oid = inh.inhrelid
JOIN pg_catalog.pg_class p ON p.oid = inh.inhparent
JOIN pg_catalog.pg_namespace n ON n.oid = p.relnamespace
WHERE n.nspname = 'tt' AND p.relname = 'items' AND c.relispartition
  AND c.relname = 'items_' || to_char(now() AT TIME ZONE 'UTC', 'YYYY_MM');
SQL
  )
  if [ -z "$part_name" ]; then
    record_fail "could not resolve the current-month items partition name"
  else
    expect_denied "tt_web SELECT tt.$part_name directly" tt_web \
      "SELECT * FROM tt.$part_name LIMIT 1;" "permission denied for table $part_name"
  fi

  # ── S2: DEFAULT-partition move and reader non-blocking ──────────────────
  #
  # The migrations pre-create only the current month plus three, so an item
  # fetched 8 months out lands in tt.items_default. ensure_item_partitions(12)
  # must move it into its monthly partition without losing the link rows or
  # changing the five link-table foreign keys, and keep items_default attached.
  # A second, no-op call must not take ACCESS EXCLUSIVE: it has to finish while
  # a tt_web reader holds an open transaction on tt.items.

  printf '\n=== S2: seed an item in the DEFAULT partition (as tt_worker/tt_web) ===\n'

  expect_ok "tt_worker INSERT a future-dated item (lands in items_default)" tt_worker \
    "INSERT INTO tt.items (source_id, url_hash, content_hash, title, title_norm, fetched_at)
     VALUES ('e2e-default-move', 'e2e-default-move-url', 'e2e-default-move-content',
             'default partition move', 'default partition move',
             date_trunc('month', now() AT TIME ZONE 'UTC') + interval '8 months' + interval '3 days');"

  expect_ok "tt_worker seed the CVE, actor and IOC the link rows reference" tt_worker \
    "INSERT INTO tt.cves (cve_id) VALUES ('CVE-2099-0001');
     INSERT INTO tt.actors (canonical_name, kind) VALUES ('e2e-default-move-actor', 'group');
     INSERT INTO tt.iocs (type, value_norm) VALUES ('ip', '198.51.100.7');"

  expect_ok "tt_worker link the item in item_cves, item_actors, item_techniques, item_iocs" tt_worker \
    "INSERT INTO tt.item_cves (item_id, item_fetched_at, cve_id)
       SELECT i.id, i.fetched_at, c.id FROM tt.items i, tt.cves c
       WHERE i.source_id = 'e2e-default-move' AND c.cve_id = 'CVE-2099-0001';
     INSERT INTO tt.item_actors (item_id, item_fetched_at, actor_id)
       SELECT i.id, i.fetched_at, a.id FROM tt.items i, tt.actors a
       WHERE i.source_id = 'e2e-default-move' AND a.canonical_name = 'e2e-default-move-actor';
     INSERT INTO tt.item_techniques (item_id, item_fetched_at, technique_id)
       SELECT i.id, i.fetched_at, 'T1001' FROM tt.items i
       WHERE i.source_id = 'e2e-default-move';
     INSERT INTO tt.item_iocs (item_id, item_fetched_at, ioc_id, confidence, source)
       SELECT i.id, i.fetched_at, x.id, 1.0, 'regex' FROM tt.items i, tt.iocs x
       WHERE i.source_id = 'e2e-default-move' AND x.value_norm = '198.51.100.7';"

  expect_ok "tt_web mark the item read (item_marks)" tt_web \
    "INSERT INTO tt.users (username, auth_mode) VALUES ('e2e-default-move', 'passkey-only');
     INSERT INTO tt.item_marks (user_id, item_id, item_fetched_at)
       SELECT u.id, i.id, i.fetched_at FROM tt.users u, tt.items i
       WHERE u.username = 'e2e-default-move' AND i.source_id = 'e2e-default-move';"

  # Assert the seed really landed in the DEFAULT partition with all five links
  # (tableoid, not just the insert's exit status).
  seed_where=$(super_psql <<'SQL'
SELECT
  (SELECT tableoid::regclass::text FROM tt.items WHERE source_id = 'e2e-default-move'),
  (SELECT count(*) FROM tt.item_cves WHERE item_id = (SELECT id FROM tt.items WHERE source_id = 'e2e-default-move')),
  (SELECT count(*) FROM tt.item_actors WHERE item_id = (SELECT id FROM tt.items WHERE source_id = 'e2e-default-move')),
  (SELECT count(*) FROM tt.item_techniques WHERE item_id = (SELECT id FROM tt.items WHERE source_id = 'e2e-default-move')),
  (SELECT count(*) FROM tt.item_iocs WHERE item_id = (SELECT id FROM tt.items WHERE source_id = 'e2e-default-move')),
  (SELECT count(*) FROM tt.item_marks WHERE item_id = (SELECT id FROM tt.items WHERE source_id = 'e2e-default-move'));
SQL
  )
  printf 'seed location and links (partition|item_cves|item_actors|item_techniques|item_iocs|item_marks): %s\n' "$seed_where"
  if [ "$seed_where" = "tt.items_default|1|1|1|1|1" ]; then
    record_pass "the future-dated item is in tt.items_default with one link row in each link table"
  else
    record_fail "seed landed as '$seed_where' (want 'tt.items_default|1|1|1|1|1')"
  fi

  fk_snapshot() {
    super_psql <<'SQL'
SELECT c.relname || '|' || con.conname || '|' || pg_get_constraintdef(con.oid)
FROM pg_catalog.pg_constraint con
JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE con.contype = 'f'
  AND con.confrelid = 'tt.items'::regclass
  AND n.nspname = 'tt'
  AND c.relname IN ('item_marks', 'item_cves', 'item_actors', 'item_techniques', 'item_iocs')
ORDER BY c.relname, con.conname;
SQL
  }

  fks_before=$(fk_snapshot)
  fk_count_before=$(printf '%s\n' "$fks_before" | grep -c . || true)
  printf 'foreign keys to tt.items before the move (%s):\n%s\n' "$fk_count_before" "$fks_before"

  expect_ok "tt_worker EXECUTE tt.ensure_item_partitions(12) (moves the default row)" tt_worker \
    'SELECT tt.ensure_item_partitions(12);'

  expected_partition=$(super_psql <<'SQL'
SELECT 'items_' || to_char(date_trunc('month', fetched_at AT TIME ZONE 'UTC'), 'YYYY_MM')
FROM tt.items
WHERE source_id = 'e2e-default-move';
SQL
  )
  printf 'expected monthly partition for the moved item: %s\n' "$expected_partition"
  if [ -z "$expected_partition" ] ||
    [ "$(super_psql <<SQL
SELECT to_regclass('tt.$expected_partition') IS NOT NULL;
SQL
    )" != "t" ]; then
    record_fail "ensure_item_partitions(12) did not create tt.$expected_partition"
  else
    move_out=$(super_psql <<SQL
SELECT
  (SELECT count(*) FROM tt.items WHERE source_id = 'e2e-default-move'
     AND tableoid = 'tt.items_default'::regclass),
  (SELECT count(*) FROM tt.items WHERE source_id = 'e2e-default-move'
     AND tableoid = 'tt.$expected_partition'::regclass),
  (SELECT count(*) FROM tt.item_cves WHERE item_id = (SELECT id FROM tt.items WHERE source_id = 'e2e-default-move')),
  (SELECT count(*) FROM tt.item_actors WHERE item_id = (SELECT id FROM tt.items WHERE source_id = 'e2e-default-move')),
  (SELECT count(*) FROM tt.item_techniques WHERE item_id = (SELECT id FROM tt.items WHERE source_id = 'e2e-default-move')),
  (SELECT count(*) FROM tt.item_iocs WHERE item_id = (SELECT id FROM tt.items WHERE source_id = 'e2e-default-move')),
  (SELECT count(*) FROM tt.item_marks WHERE item_id = (SELECT id FROM tt.items WHERE source_id = 'e2e-default-move')),
  (SELECT count(*)
     FROM pg_catalog.pg_inherits inh
     JOIN pg_catalog.pg_class c ON c.oid = inh.inhrelid
     JOIN pg_catalog.pg_class p ON p.oid = inh.inhparent
     JOIN pg_catalog.pg_namespace n ON n.oid = p.relnamespace
    WHERE n.nspname = 'tt' AND p.relname = 'items' AND c.relname = 'items_default');
SQL
    )
    printf 'after the move (default|new partition|item_cves|item_actors|item_techniques|item_iocs|item_marks|default attached): %s\n' "$move_out"
    if [ "$move_out" = "0|1|1|1|1|1|1|1" ]; then
      record_pass "the default-partition row moved into tt.$expected_partition, all five link rows survived, items_default is still attached"
    else
      record_fail "move outcome was '$move_out' (want '0|1|1|1|1|1|1|1')"
    fi
  fi

  fks_after=$(fk_snapshot)
  fk_count_after=$(printf '%s\n' "$fks_after" | grep -c . || true)
  printf 'foreign keys to tt.items after the move (%s):\n%s\n' "$fk_count_after" "$fks_after"
  if [ "$fk_count_after" -ne 5 ]; then
    record_fail "expected 5 foreign keys to tt.items after the move, found $fk_count_after"
  elif [ "$fks_before" != "$fks_after" ]; then
    record_fail "the link-table foreign keys to tt.items changed during the move"
  else
    record_pass "the 5 link-table foreign keys to tt.items are byte-identical before and after the move"
  fi

  # A no-op call must not take ACCESS EXCLUSIVE. Hold an ACCESS SHARE reader in
  # an open tt_web transaction, then require ensure_item_partitions to return
  # in under 2s (it blocked ~3s when the unconditional LOCK TABLE was present).
  printf '\n=== S2: a no-op ensure_item_partitions must not wait behind a reader ===\n'
  now_s() { perl -MTime::HiRes=time -e 'printf "%.3f", time'; }
  reader_pid=0
  (printf 'BEGIN;\nSELECT count(*) FROM tt.items;\nSELECT pg_sleep(10);\nCOMMIT;\n' |
    role_psql tt_web) >"$tmp/reader.log" 2>&1 &
  reader_pid=$!
  reader_ready=0
  for _ in $(seq 1 15); do
    reader_wait=$(super_psql <<'SQL'
SELECT count(*) FROM pg_catalog.pg_stat_activity
WHERE usename = 'tt_web' AND state = 'active' AND query LIKE '%pg_sleep%';
SQL
    )
    if [ "$reader_wait" != "0" ]; then
      reader_ready=1
      break
    fi
    sleep 1
  done
  if [ "$reader_ready" -ne 1 ]; then
    record_fail "could not observe the tt_web reader holding its transaction"
    cat "$tmp/reader.log" || true
  else
    t0=$(now_s)
    noop_status=0
    noop_out=$(printf 'SELECT tt.ensure_item_partitions(12);\n' | role_psql tt_worker 2>&1) || noop_status=$?
    t1=$(now_s)
    elapsed=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.2f", b-a}')
    printf '%s\n' "$noop_out"
    printf 'ensure_item_partitions(12) took %ss with a tt_web reader holding an open transaction\n' "$elapsed"
    if [ "$noop_status" -ne 0 ]; then
      record_fail "the no-op ensure_item_partitions failed while a reader was open"
    elif ! awk -v e="$elapsed" 'BEGIN{exit !(e < 2)}'; then
      record_fail "the no-op ensure_item_partitions waited ${elapsed}s behind the reader (want < 2s)"
    else
      record_pass "the no-op ensure_item_partitions finished in ${elapsed}s with a tt_web reader open"
    fi
  fi
  if [ "$reader_pid" -ne 0 ]; then
    wait "$reader_pid" 2>/dev/null || true
    if grep -qi 'ERROR' "$tmp/reader.log"; then
      record_fail "the tt_web reader transaction failed"
      cat "$tmp/reader.log" || true
    fi
  fi

  # Seeded retention: an old unlinked item is deleted with its link rows, an old
  # hit-linked item is kept, and an empty old partition is dropped.
  printf '\n=== Retention seeding (as postgres superuser) ===\n'
  seed_status=0
  super_psql <<'SQL' || seed_status=$?
INSERT INTO tt.users (username, auth_mode) VALUES ('retention-e2e', 'passkey-only');

-- Create the old partitions as tt_migrate (which owns tt.items and is the
-- SECURITY DEFINER of the retention function), matching how the real
-- tt.ensure_item_partitions creates them. Created as the superuser they would
-- be owned by postgres, which the retention function (running as tt_migrate)
-- could not read.
SET ROLE tt_migrate;
CREATE TABLE tt.items_2019_01 PARTITION OF tt.items
  FOR VALUES FROM ('2019-01-01 00:00:00+00') TO ('2019-02-01 00:00:00+00');
CREATE TABLE tt.items_2020_01 PARTITION OF tt.items
  FOR VALUES FROM ('2020-01-01 00:00:00+00') TO ('2020-02-01 00:00:00+00');
RESET ROLE;

-- The function deletes an old item only if its watchlist result is current
-- (the state row exists, the item carries its epoch and was extracted at its
-- extractor version). Both seeded items are made current, so the hit-linked one
-- survives only because of its ioc_hits row.
INSERT INTO tt.grouping_state (only_row) VALUES (true) ON CONFLICT DO NOTHING;

WITH new_item AS (
  INSERT INTO tt.items (source_id, url_hash, content_hash, title, title_norm, fetched_at, watch_epoch, extracted_version)
  VALUES ('e2e-retention-unlinked', '', '', 'old unlinked', 'old unlinked', '2020-01-05 00:00:00+00',
          (SELECT watch_epoch FROM tt.grouping_state), (SELECT extract_version FROM tt.grouping_state))
  RETURNING id, fetched_at
)
INSERT INTO tt.item_techniques (item_id, item_fetched_at, technique_id)
SELECT id, fetched_at, 'T1001' FROM new_item;

WITH new_item AS (
  INSERT INTO tt.items (source_id, url_hash, content_hash, title, title_norm, fetched_at, watch_epoch, extracted_version)
  VALUES ('e2e-retention-hit', '', '', 'hit-linked old', 'hit-linked old', '2020-01-10 00:00:00+00',
          (SELECT watch_epoch FROM tt.grouping_state), (SELECT extract_version FROM tt.grouping_state))
  RETURNING id
), new_ioc AS (
  INSERT INTO tt.tracked_iocs (type, value_norm, added_by)
  SELECT 'ipv4', '192.0.2.1', id FROM tt.users WHERE username = 'retention-e2e'
  RETURNING id
)
INSERT INTO tt.ioc_hits (tracked_ioc_id, kind, item_id)
SELECT new_ioc.id, 'feed-mention', new_item.id FROM new_item, new_ioc;
SQL
  if [ "$seed_status" -ne 0 ]; then
    record_fail "retention seeding failed (psql exited $seed_status)"
  else
    record_pass "retention seeding completed"
  fi

  expect_ok "tt_worker EXECUTE tt.retention_delete_items('30 days')" tt_worker \
    "SELECT tt.retention_delete_items('30 days');"

  retention_out=$(super_psql <<'SQL'
SELECT
  (SELECT count(*) FROM tt.items WHERE source_id = 'e2e-retention-unlinked'),
  (SELECT count(*) FROM tt.item_techniques
    WHERE technique_id = 'T1001'
      AND item_id = (SELECT id FROM tt.items WHERE source_id = 'e2e-retention-unlinked')),
  (SELECT count(*) FROM tt.items WHERE source_id = 'e2e-retention-hit'),
  (SELECT to_regclass('tt.items_2019_01') IS NULL),
  (SELECT to_regclass('tt.items_2020_01') IS NOT NULL);
SQL
  )
  printf 'retention outcome (unlinked|link|hit|empty-dropped|kept-partition): %s\n' "$retention_out"
  if [ "$retention_out" = "0|0|1|t|t" ]; then
    record_pass "retention deleted the unlinked item and its link rows, kept the hit-linked item, dropped the empty old partition"
  else
    record_fail "retention outcome was '$retention_out' (want '0|0|1|t|t')"
  fi

  # Negative proof: the hit-linked item is kept only by its ioc_hits row. With
  # that row removed (inside a transaction that is rolled back) the same call
  # deletes it, so the assertion above cannot pass for another reason.
  neg_out=$(super_psql <<'SQL'
BEGIN;
DELETE FROM tt.ioc_hits WHERE item_id = (SELECT id FROM tt.items WHERE source_id = 'e2e-retention-hit');
SELECT tt.retention_delete_items('30 days');
SELECT count(*) FROM tt.items WHERE source_id = 'e2e-retention-hit';
ROLLBACK;
SQL
  )
  neg_out=$(printf '%s' "$neg_out" | tr '\n' ' ')
  printf 'retention with the ioc_hits row removed (deleted, remaining; rolled back): %s\n' "$neg_out"
  if [ "$neg_out" = "1 0" ] && [ "$(super_psql <<'SQL'
SELECT count(*) FROM tt.items WHERE source_id = 'e2e-retention-hit';
SQL
)" = 1 ]; then
    record_pass "without its ioc_hits row the hit-linked item is deleted (rolled back), so the ioc_hits row is what kept it"
  else
    record_fail "negative proof: '$neg_out' (want '1 0' and the item back after the rollback)"
  fi

  expect_denied "tt_worker tt.retention_delete_items('-1 day') is rejected" tt_worker \
    "SELECT tt.retention_delete_items('-1 day');" 'older_than must be at least 7 days'
  expect_denied "tt_worker tt.retention_delete_items('0 days') is rejected" tt_worker \
    "SELECT tt.retention_delete_items('0 days');" 'older_than must be at least 7 days'

  expect_denied "tt_worker tt.ensure_item_partitions(25) is rejected" tt_worker \
    "SELECT tt.ensure_item_partitions(25);" 'months_ahead must be between 0 and 24'

  # S4: deleting a user leaves its audit_log rows' user_id unchanged (no FK).
  printf '\n=== S4: audit_log user_id survives a user delete ===\n'
  seed_status=0
  super_psql <<'SQL' || seed_status=$?
INSERT INTO tt.users (username, auth_mode) VALUES ('audit-e2e', 'passkey-only');
INSERT INTO tt.audit_log (user_id, action)
SELECT id, 'e2e-delete-user' FROM tt.users WHERE username = 'audit-e2e';
SQL
  if [ "$seed_status" -ne 0 ]; then
    record_fail "audit-log seeding failed (psql exited $seed_status)"
  else
    audit_user_id=$(super_psql <<'SQL'
SELECT id FROM tt.users WHERE username = 'audit-e2e';
SQL
    )
    expect_ok "tt_web DELETE the seeded user (audit-e2e)" tt_web \
      "DELETE FROM tt.users WHERE username = 'audit-e2e';"
    audit_left=$(super_psql <<'SQL'
SELECT user_id FROM tt.audit_log WHERE action = 'e2e-delete-user';
SQL
    )
    printf 'audit_log.user_id after deleting user %s: %s\n' "$audit_user_id" "$audit_left"
    if [ -n "$audit_user_id" ] && [ "$audit_left" = "$audit_user_id" ]; then
      record_pass "audit_log keeps its user_id after the user is deleted"
    else
      record_fail "audit_log.user_id changed ($audit_user_id -> $audit_left)"
    fi
  fi
fi

printf '\n%d passed, %d failed\n' "$pass_count" "$fail_count"
if [ "$fail_count" -ne 0 ]; then
  exit 1
fi
