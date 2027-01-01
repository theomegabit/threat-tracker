# shellcheck shell=bash disable=SC2034
# Shared by scripts/backup.sh and scripts/restore.sh (sourced, not run).

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
db_name=threattracker

# no_acl PATH: remove any macOS access control list and check it is gone. Such
# grants survive chmod and are inherited by new files. On Linux a POSIX ACL
# cannot grant more than the group bits allow, and those are zero here.
no_acl() {
  [ "$(uname -s)" = Darwin ] || return 0
  local listing
  /bin/chmod -N "$1" && listing=$(/bin/ls -lde "$1") && ! grep -Eq '^ *[0-9]+: ' <<<"$listing"
}

# compose_env NAME: move to the repo and set what compose.yaml needs to parse.
compose_env() {
  command -v docker >/dev/null 2>&1 || { printf '%s: docker is not on PATH\n' "$1" >&2; exit 1; }
  cd "$repo_root" || exit 1
  if [ -z "${TT_BIND_ADDR:-}" ] || [ -z "${TT_PORT:-}" ]; then
    local bind
    bind=$("$repo_root/scripts/read-bind.sh") || exit 1
    TT_BIND_ADDR=${bind% *}
    TT_PORT=${bind#* }
  fi
  export TT_BIND_ADDR TT_PORT
}

# postgres_container NAME: the id of the running postgres container.
postgres_container() {
  local id
  id=$(docker compose ps -q --status running postgres) || { printf '%s: docker compose failed\n' "$1" >&2; exit 1; }
  [ -n "$id" ] || { printf '%s: postgres is not running; start the stack with "make up" first\n' "$1" >&2; exit 1; }
  printf '%s\n' "$id" | head -n 1
}

# readable_dump CONTAINER FILE: read the whole archive, so a truncated or foreign
# file fails here. The SQL it produces goes to /dev/null.
readable_dump() {
  docker exec -i --user postgres "$1" pg_restore -f /dev/null <"$2"
}
