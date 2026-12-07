#!/usr/bin/env bash
# Temporary local startup secrets for the Compose card; the secrets card will
# replace this provider. Files stay 0600 and are never printed.
# This interim script targets Docker Desktop/OrbStack on macOS. On native Linux,
# container uids 65532 and 70 cannot read host-owned 0600 files; the secrets card
# replaces this delivery mechanism.

set -euo pipefail

if [ "$(uname -s)" = Linux ]; then
  printf '%s\n' 'WARNING: dev secrets target Docker Desktop/OrbStack on macOS; native Linux bind mounts may not be readable by container uids.' >&2
fi

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
secrets_dir=${TT_SECRETS_DIR:-$repo_root/run/secrets}
names=(db_postgres_password db_tt_migrate_password db_tt_web_password db_tt_worker_password)
present=0
for name in "${names[@]}"; do
  [ -s "$secrets_dir/$name" ] && present=$((present + 1))
done
if [ "$present" -ne 0 ] && [ "$present" -ne "${#names[@]}" ]; then
  printf '%s\n' "ERROR: incomplete secrets directory $secrets_dir. Restore the missing file(s), or recover with: make down; remove the postgres-data volume; delete ./run/secrets; then run make up." >&2
  exit 1
fi
if [ "$present" -eq "${#names[@]}" ]; then
  chmod 0700 "$secrets_dir" 2>/dev/null || true
  for name in "${names[@]}"; do
    chmod 0600 "$secrets_dir/$name" 2>/dev/null || true
  done
  exit 0
fi

mkdir -p "$secrets_dir"
chmod 0700 "$secrets_dir" 2>/dev/null || true

for name in "${names[@]}"; do
  path="$secrets_dir/$name"
  if [ ! -s "$path" ]; then
    umask 077
    openssl rand -hex 24 >"$path"
  fi
  chmod 0600 "$path" 2>/dev/null || true
done
