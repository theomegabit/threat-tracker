#!/usr/bin/env bash
# Create the ThreatTracker database roles, schema tt, and baseline privileges.
#
# Runs once, as the postgres superuser, from docker-entrypoint-initdb.d in the
# official postgres:17-alpine image (design §3, §4.2). This script owns ALL
# bootstrap (decisions-r1 decision 1): the roles, schema tt (owned by
# tt_migrate), the pg_trgm extension installed into schema tt, and the
# database/schema grants.
#
# Passwords live in files under $TT_SECRETS_DIR (default /run/secrets). They are
# read by psql itself, inside the SQL heredoc below, with backtick \set: psql
# runs `cat <file>` and assigns the output to a psql variable, so a password
# value never appears in this script's source, in psql's argv, or in this
# script's environment. The only thing handed to psql on its command line is the
# secrets DIRECTORY path (a psql variable), never a secret. The roles are
# created with each password quoted as :'...'.
#
# Env: POSTGRES_DB    the application database (required; the image always sets it)
#      TT_SECRETS_DIR  where the password files live (default /run/secrets)

set -euo pipefail

secrets_dir=${TT_SECRETS_DIR:-/run/secrets}

if [ -z "${POSTGRES_DB:-}" ]; then
  printf '10-roles: POSTGRES_DB is not set\n' >&2
  exit 1
fi
db=$POSTGRES_DB

# require_password_file NAME: fail on a missing or empty secret file. This only
# stats the file (it never reads a value into a shell variable), so no password
# reaches this script's argv or environment.
require_password_file() {
  local name=$1 path
  path="$secrets_dir/$name"
  if [ ! -f "$path" ]; then
    printf '10-roles: secret file %s is missing\n' "$path" >&2
    return 1
  fi
  if [ ! -s "$path" ]; then
    printf '10-roles: secret file %s is empty\n' "$path" >&2
    return 1
  fi
}

require_password_file db_tt_migrate_password
require_password_file db_tt_web_password
require_password_file db_tt_worker_password

psql -X -q -w -v ON_ERROR_STOP=1 \
  --set=secrets_dir="$secrets_dir" \
  --set=db_name="$db" \
  --dbname="$db" <<'SQL'
SET password_encryption = 'scram-sha-256';

-- Load each password with psql's backtick \set so psql reads the secret file
-- itself (the trailing newline is dropped by psql). The value never appears in
-- psql's argv, in this script's environment, or in this SQL text.
\set migrate_password `cat :'secrets_dir'/db_tt_migrate_password`
\set web_password `cat :'secrets_dir'/db_tt_web_password`
\set worker_password `cat :'secrets_dir'/db_tt_worker_password`

CREATE ROLE tt_migrate LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT
  PASSWORD :'migrate_password';
CREATE ROLE tt_web LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT
  PASSWORD :'web_password';
CREATE ROLE tt_worker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT
  PASSWORD :'worker_password';

-- Trigram matching (design §13), installed into schema tt so nothing ever
-- needs public. Created here as the superuser because tt_migrate must not be.
-- Schema tt is owned by tt_migrate, so migrations create objects in it without
-- any CREATE ON DATABASE privilege.
CREATE SCHEMA tt AUTHORIZATION tt_migrate;
CREATE EXTENSION IF NOT EXISTS pg_trgm SCHEMA tt;

-- public is not used. Revoke everything from PUBLIC and grant nothing on it.
REVOKE ALL ON SCHEMA public FROM PUBLIC;

-- The database is connect-only for the roles: objects live in schema tt.
REVOKE ALL ON DATABASE :"db_name" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db_name" TO tt_migrate, tt_web, tt_worker;

ALTER ROLE tt_migrate SET search_path = tt;
ALTER ROLE tt_web SET search_path = tt;
ALTER ROLE tt_worker SET search_path = tt;

REVOKE CONNECT ON DATABASE postgres, template1 FROM PUBLIC;
SQL
