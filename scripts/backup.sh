#!/usr/bin/env bash
# ThreatTracker backup: dump the database to ./backups. Run by `make backup`.
#
# pg_dump runs inside the postgres container over its local socket, where
# pg_hba.conf authenticates the postgres OS user by peer: no password is read,
# put on a command line or printed. The dump is written to a temporary file,
# read back in full and only then given its final name, so a failed run leaves
# no file behind. The directory is 0700 and the file 0600.
#
# The directory must be a real directory (not a symbolic link) that you own and
# nobody else can write to; on macOS its access control list is removed. The
# script moves into it once, checks that, and then uses names relative to it, so
# replacing the path during the run cannot send the dump elsewhere. The
# directories above it are trusted.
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
# "link/" and "link/." would follow a symbolic link past the checks below.
while :; do
  case $backup_dir in
    ?*/) backup_dir=${backup_dir%/} ;;
    ?*/.) backup_dir=${backup_dir%/.} ;;
    *) break ;;
  esac
done

# True when the current directory is what the path names (not through a link),
# belongs to this user and is not writable by group or others. One lstat, so
# there is nothing to swap between two checks.
same_dir() {
  perl -e 'my @p = lstat($ARGV[0]) or exit 1; my @d = stat(".") or exit 1; exit($p[0] == $d[0] && $p[1] == $d[1] && $d[4] == $> && !($d[2] & 022) ? 0 : 1)' "$backup_dir"
}
refuse_dir() {
  printf 'backup: %s must be a directory (not a symbolic link) that you own and only you can write to; no backup was written\n' "$backup_dir" >&2
  exit 1
}

compose_env backup
pg=$(postgres_container backup)

umask 077
[ ! -L "$backup_dir" ] || refuse_dir
mkdir -p "$backup_dir" || refuse_dir
cd "$backup_dir" || refuse_dir
same_dir || refuse_dir
chmod 0700 .
no_acl . || {
  printf 'backup: could not remove the access control list of %s; no backup was written\n' "$backup_dir" >&2
  exit 1
}

partial=
cleanup() { [ -z "$partial" ] || rm -f -- "$partial"; }
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

partial=$(mktemp ./.partial.XXXXXX)
chmod 0600 "$partial"
no_acl "$partial" || {
  printf 'backup: could not remove the access control list of the new file; no backup was written\n' >&2
  exit 1
}

# --load-via-partition-root: rows are restored into the parent table, so a
# restore does not depend on which monthly partitions exist by then.
docker exec --user postgres "$pg" pg_dump -U postgres -w --format=custom --load-via-partition-root "$db_name" >"$partial" || {
  printf 'backup: pg_dump failed; no backup was written\n' >&2
  exit 1
}
readable_dump "$pg" "$partial" || {
  printf 'backup: the dump could not be read back; no backup was written\n' >&2
  exit 1
}

same_dir || refuse_dir
name=threattracker-$(date -u +%Y%m%dT%H%M%SZ)-$$.dump
if [ -e "./$name" ] || [ -L "./$name" ]; then
  printf 'backup: %s already exists; nothing was overwritten\n' "$name" >&2
  exit 1
fi
mv -- "$partial" "./$name"
partial=
printf 'backup: wrote %s\n' "$backup_dir/$name"
printf 'backup: it holds sensitive data and is not encrypted; keep it together with config/threattracker.yaml and your sealing key (README, "Backup and restore")\n'
