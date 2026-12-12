#!/bin/sh
# Start postgres once its secrets have been delivered (design §4.7).
#
# `make unlock` pushes the password files into this container's /run/secrets
# after it has started, so the first start has to wait for them. Only the first
# initialisation of the data directory reads them: an existing database keeps
# its role passwords inside the data directory. A restart therefore does not
# need `make unlock`, and POSTGRES_PASSWORD_FILE is dropped so the image's
# entrypoint does not look for a file that is no longer there.

# Known limit: on the first initialisation the upstream docker-entrypoint.sh
# reads POSTGRES_PASSWORD_FILE into POSTGRES_PASSWORD and PGPASSWORD and exports
# them to its init subprocesses (initdb, the init scripts), then unsets them.
# The running postgres server (PID 1) never has them. This pre-dates the secrets
# work and is accepted; only a custom init would avoid it.

set -eu

secrets_dir=${TT_SECRETS_DIR:-/run/secrets}
data_dir=${PGDATA:-/var/lib/postgresql/data}
names="db_postgres_password db_tt_migrate_password db_tt_web_password db_tt_worker_password"

if [ -s "$data_dir/PG_VERSION" ]; then
  unset POSTGRES_PASSWORD_FILE
else
  announced=
  while :; do
    missing=
    for name in $names; do
      [ -s "$secrets_dir/$name" ] || missing=1
    done
    [ -z "$missing" ] && break
    if [ -z "$announced" ]; then
      printf '%s\n' 'postgres is locked: its secret files are not present; run `make unlock` on the host' >&2
      announced=1
    fi
    sleep 1
  done
fi

exec docker-entrypoint.sh "$@"
