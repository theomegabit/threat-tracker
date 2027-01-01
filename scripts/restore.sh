#!/usr/bin/env bash
# ThreatTracker restore: replace the stored data with a `make backup` dump. Run
# by `make restore FILE=backups/<name>.dump` on a stack that is up (README,
# "Backup and restore").
#
# The file is treated as data, never as a script. No SQL and no psql command in
# it is run:
#
#  1. Copy the file into a private directory; only that copy is read.
#  2. pg_restore turns it into text inside a throwaway container with no
#     network, no volumes and a read-only filesystem.
#  3. restore-filter.pl takes only the COPY data and sequence numbers out of that
#     text and writes the statements itself. The dump must hold every table and
#     sequence of the installed database, with the same columns and schema
#     version, or nothing is touched.
#  4. Ask for confirmation (or TT_RESTORE_CONFIRM=yes without a terminal).
#  5. Stop web and worker, then in ONE transaction, as the schema's owner
#     tt_migrate (not the superuser): drop the foreign keys, empty the tables,
#     load the rows, add the foreign keys back (which checks the rows). The
#     schema itself is never dropped. Any error rolls all of it back.
#  6. Run unlock.sh, which gives web and worker their secrets again.
#
# Honours COMPOSE_PROJECT_NAME and COMPOSE_FILE like docker compose does.

set -euo pipefail

file=${1:-}
if [ -z "$file" ]; then
  printf 'restore: name the dump: make restore FILE=backups/<name>.dump\n' >&2
  exit 2
fi
if [ ! -f "$file" ] || [ ! -r "$file" ]; then
  printf 'restore: %s is not a readable file\n' "$file" >&2
  exit 2
fi
case $file in /*) ;; *) file=$PWD/$file ;; esac

# secrets-common.sh sets repo_root too, and gives the lock that init, unlock and
# rotate-key use.
# shellcheck source=secrets-common.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/secrets-common.sh"
# shellcheck source=backup-common.sh
. "$repo_root/scripts/backup-common.sh"

compose_env restore

holds_lock=0
lock_file=$(dirname -- "$stage_dir")/.unlock.lock
lock_timeout=${TT_UNLOCK_TIMEOUT:-180}
restart_pending=0
work=

# Whatever ends the script after web and worker were stopped, they are started
# and unlocked again (on a failed load, with the database as it was).
# shellcheck disable=SC2329 # called by the EXIT trap
cleanup() {
  local status=$?
  trap - EXIT
  trap '' INT TERM
  if [ -n "$work" ]; then
    rm -f -- "$work/dump" "$work/spec" "$work/data.sql" "$work/rows.sql" "$work/load.sql" "$work/load.err"
    rmdir -- "$work"
  fi
  if [ "$holds_lock" -eq 1 ]; then
    release_lock
  fi
  if [ "$restart_pending" -eq 1 ] && ! "$repo_root/scripts/unlock.sh"; then
    printf 'restore: the stack could not be unlocked again; run "make unlock"\n' >&2
    [ "$status" -ne 0 ] || status=1
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

acquire_lock

pg=$(postgres_container restore)
image=$(docker inspect -f '{{.Image}}' "$pg")

umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/tt-restore.XXXXXX")
no_acl "$work" || {
  printf 'restore: could not remove the access control list of %s; nothing was changed\n' "$work" >&2
  exit 1
}
cp -- "$file" "$work/dump"

query() { docker exec -i --user postgres "$pg" psql -X -q -A -t -w -v ON_ERROR_STOP=1 -U postgres -d "$db_name" <<<"SET search_path = pg_catalog; $1"; }

# What the installed release's database looks like.
query "
SELECT 'table ' || c.relname || ' ' || string_agg(a.attname, ',' ORDER BY a.attname)
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped AND a.attgenerated = ''
  WHERE n.nspname = 'tt' AND c.relkind IN ('r', 'p') AND NOT c.relispartition GROUP BY c.relname;
SELECT 'sequence ' || c.relname || CASE WHEN EXISTS (
    SELECT 1 FROM pg_depend d JOIN pg_class t ON t.oid = d.refobjid
    WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.refclassid = 'pg_class'::regclass
      AND d.deptype IN ('a', 'i') AND t.relname IN ('goose_db_version', 'river_migration'))
  THEN ' history' ELSE '' END
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'tt' AND c.relkind = 'S';
SELECT 'version goose ' || version_id FROM tt.goose_db_version WHERE is_applied;
SELECT 'version river ' || line || ' ' || version FROM tt.river_migration;
" >"$work/spec"

docker run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --user 70:70 --pids-limit 64 --memory 512m --entrypoint pg_restore "$image" --data-only -f - \
  <"$work/dump" >"$work/data.sql" 2>"$work/load.err" || {
  printf 'restore: %s is not a complete database dump; nothing was changed\n' "$file" >&2
  exit 1
}
perl "$repo_root/scripts/restore-filter.pl" "$work/spec" <"$work/data.sql" >"$work/rows.sql" || exit 1

# The statements around the rows, all from the installed database's catalog.
foreign_keys="FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'tt' AND k.contype = 'f' AND k.conparentid = 0"
# User triggers keep counters and send notifications for the running app. The
# dump already holds their results, so they are off while the rows go in.
user_triggers="FROM pg_trigger g JOIN pg_class c ON c.oid = g.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'tt' AND NOT g.tgisinternal AND g.tgparentid = 0 AND g.tgenabled = 'O'"
{
  # postgres quotes row values in its errors. Nothing of this transaction goes
  # to the server log (set while still superuser, before the role changes).
  printf '%s\n' 'BEGIN;' \
    "SET LOCAL log_min_messages = 'panic'; SET LOCAL log_min_error_statement = 'panic'; SET LOCAL log_error_verbosity = 'terse';" \
    'SET LOCAL ROLE tt_migrate;' 'SET LOCAL search_path = tt, pg_catalog;' "SET LOCAL client_encoding = 'UTF8';"
  query "SELECT format('ALTER TABLE tt.%I DISABLE TRIGGER %I;', c.relname, g.tgname) $user_triggers;"
  query "SELECT format('ALTER TABLE tt.%I DROP CONSTRAINT %I;', c.relname, k.conname) $foreign_keys;"
  query "SELECT 'TRUNCATE ' || string_agg(format('tt.%I', c.relname), ', ') || ';' FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'tt' AND c.relkind IN ('r', 'p') AND NOT c.relispartition AND c.relname NOT IN ('goose_db_version', 'river_migration');"
  cat "$work/rows.sql"
  query "SELECT format('ALTER TABLE tt.%I ENABLE TRIGGER %I;', c.relname, g.tgname) $user_triggers;"
  query "SELECT format('ALTER TABLE tt.%I ADD CONSTRAINT %I %s;', c.relname, k.conname, pg_get_constraintdef(k.oid)) $foreign_keys;"
  printf 'COMMIT;\n'
} >"$work/load.sql"

if [ "${TT_RESTORE_CONFIRM:-}" != yes ]; then
  if [ ! -t 0 ]; then
    printf 'restore: this REPLACES all stored data; set TT_RESTORE_CONFIRM=yes to do that without a terminal. Nothing was changed.\n' >&2
    exit 2
  fi
  printf 'This REPLACES all ThreatTracker data in this stack with %s.\nEverything added since that backup is lost. Type "restore" to continue: ' "$file"
  answer=
  read -r answer || true
  if [ "$answer" != restore ]; then
    printf 'restore: not confirmed; nothing was changed\n' >&2
    exit 2
  fi
fi

running=$(docker compose ps -q --status running --status restarting web worker)
if [ -n "$running" ]; then
  restart_pending=1
fi
docker compose stop web worker >/dev/null

require_lock
# Only the SQLSTATE code of an error is shown: the message, DETAIL and CONTEXT
# can all hold row values.
docker exec -i --user postgres "$pg" psql -X -q -w -v ON_ERROR_STOP=1 -v VERBOSITY=sqlstate -v SHOW_CONTEXT=never -U postgres -d "$db_name" <"$work/load.sql" >/dev/null 2>"$work/load.err" || {
  code=$(sed -n 's/.*ERROR:  \([0-9A-Z]\{5\}\)$/\1/p' "$work/load.err" | head -n 1)
  printf 'restore: loading failed (postgres error code %s); the transaction was rolled back and the database is unchanged\n' "${code:-unknown}" >&2
  exit 1
}
printf 'restore: the database now holds %s\n' "$file"

# The EXIT trap releases the lock and then runs unlock.sh (which takes it).
[ "$restart_pending" -eq 1 ] || printf 'restore: web and worker were not running; run "make up"\n'
