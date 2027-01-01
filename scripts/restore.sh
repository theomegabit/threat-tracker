#!/usr/bin/env bash
# ThreatTracker restore: replace the database with a `make backup` dump. Run by
# `make restore FILE=backups/<name>.dump` on a stack that is up (README, "Backup
# and restore").
#
#  1. Read the whole dump, so a truncated or unrelated file is refused before
#     anything changes.
#  2. Ask for confirmation (or TT_RESTORE_CONFIRM=yes without a terminal).
#  3. Stop web and worker, so nothing writes or holds locks.
#  4. Drop schema tt (every ThreatTracker object) and load the dump in ONE
#     transaction: if anything fails, the database is left as it was.
#  5. Run unlock.sh, which runs the migrations (a dump from an older release is
#     brought up to date) and gives web and worker their secrets again.
#
# The SQL goes over postgres's local socket (peer authentication): no password
# is read. Honours COMPOSE_PROJECT_NAME and COMPOSE_FILE like docker compose.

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

# Whatever ends the script after web and worker were stopped, they are started
# and unlocked again (on a failed load, with the database as it was).
# shellcheck disable=SC2329 # called by the EXIT trap
cleanup() {
  local status=$?
  trap - EXIT
  trap '' INT TERM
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

readable_dump "$pg" "$file" || {
  printf 'restore: %s is not a complete database dump; nothing was changed\n' "$file" >&2
  exit 1
}
toc=$(docker exec -i --user postgres "$pg" pg_restore --list <"$file")
if ! grep -Eq ' SCHEMA - tt ' <<<"$toc" || ! grep -Eq ' TABLE DATA tt users ' <<<"$toc"; then
  printf 'restore: %s is not a ThreatTracker backup; nothing was changed\n' "$file" >&2
  exit 1
fi

if [ "${TT_RESTORE_CONFIRM:-}" != yes ]; then
  if [ ! -t 0 ]; then
    printf 'restore: this REPLACES the whole database; set TT_RESTORE_CONFIRM=yes to do that without a terminal. Nothing was changed.\n' >&2
    exit 2
  fi
  printf 'This REPLACES the whole database of this stack with %s.\nEverything added since that backup is lost. Type "restore" to continue: ' "$file"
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

# COMMIT is sent only when pg_restore succeeded. Without it psql reaches the end
# of its input inside the transaction, which postgres then rolls back.
require_lock
{
  printf 'BEGIN;\nDROP SCHEMA IF EXISTS tt CASCADE;\n'
  docker exec -i --user postgres "$pg" pg_restore -f - <"$file" && printf 'COMMIT;\n'
} | docker exec -i --user postgres "$pg" psql -X -q -w -v ON_ERROR_STOP=1 -U postgres -d "$db_name" >/dev/null || {
  printf 'restore: loading failed; the transaction was rolled back and the database is unchanged\n' >&2
  exit 1
}
printf 'restore: the database now holds %s\n' "$file"

# The EXIT trap releases the lock and then runs unlock.sh (which takes it).
[ "$restart_pending" -eq 1 ] || printf 'restore: web and worker were not running; run "make up" (it applies any newer migrations)\n'
