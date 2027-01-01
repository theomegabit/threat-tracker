#!/usr/bin/env bash
# ThreatTracker backup: dump the database to ./backups. Run by `make backup`.
#
# pg_dump runs inside the postgres container over its local socket, where
# pg_hba.conf authenticates the postgres OS user by peer: no password is read,
# put on a command line or printed. The dump is written to a temporary file,
# read back in full and only then given its final name, so a failed run leaves
# no file behind. The directory is 0700 and the file 0600.
#
# The dump holds sensitive rows (password hashes, passkey records, sessions, the
# audit log, tracked indicators). It is not encrypted. It does not hold the
# config file or any key: see README, "Backup and restore".
#
# TT_BACKUP_DIR overrides the directory (default ./backups). Honours
# COMPOSE_PROJECT_NAME and COMPOSE_FILE like docker compose does.

set -euo pipefail

# shellcheck source=backup-common.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/backup-common.sh"

backup_dir=${TT_BACKUP_DIR:-$repo_root/backups}
case $backup_dir in /*) ;; *) backup_dir=$PWD/$backup_dir ;; esac

compose_env backup
pg=$(postgres_container backup)

umask 077
mkdir -p "$backup_dir"
chmod 0700 "$backup_dir"

partial=
cleanup() { [ -z "$partial" ] || rm -f -- "$partial"; }
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

partial=$(mktemp "$backup_dir/.partial.XXXXXX")
chmod 0600 "$partial"

docker exec --user postgres "$pg" pg_dump -U postgres -w --format=custom "$db_name" >"$partial" || {
  printf 'backup: pg_dump failed; no backup was written\n' >&2
  exit 1
}
readable_dump "$pg" "$partial" || {
  printf 'backup: the dump could not be read back; no backup was written\n' >&2
  exit 1
}

final=$backup_dir/threattracker-$(date -u +%Y%m%dT%H%M%SZ)-$$.dump
[ ! -e "$final" ] || { printf 'backup: %s already exists; nothing was overwritten\n' "$final" >&2; exit 1; }
mv -- "$partial" "$final"
partial=
printf 'backup: wrote %s\n' "$final"
printf 'backup: it holds sensitive data and is not encrypted; keep it together with config/threattracker.yaml and your sealing key (README, "Backup and restore")\n'
