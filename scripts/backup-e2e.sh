#!/usr/bin/env bash
# End-to-end proof for backup and restore: `make backup-e2e`.
#
# A first stack is seeded and holds one sealed value in its config; `make backup`
# dumps it. The stack and its volume are then removed and a fresh stack is set up
# the way README "Backup and restore" says, from the saved config file and sealing
# key only (new database passwords). `make restore` loads the dump into it: row
# counts and contents, sequences, constraints, triggers, owners and grants must
# match the first stack, and the restarted worker must open the sealed value.
#
# Negative proofs:
#   backup   failed, truncated and interrupted pg_dump leave no file; a linked,
#            shared or mid-run replaced directory is refused. The same checks
#            fail against a backup.sh without its cleanup or its directory checks.
#   restore  truncated, foreign, incomplete, other-version and other-column dumps,
#            a missing confirmation, a load that fails half way and two crafted
#            archives change nothing and run nothing. The crafted archives DO run
#            their SQL when piped to psql as restore once did. The source file is
#            swapped mid-run and the restore still uses its own copy; without the
#            copy it does not. `make init` refuses the config without its key.
#   make     FILE='$(shell ...)' is not expanded, from the command line or the
#            environment, nor is another input of the scripts; without the
#            protections they are. `make image` gets no new way to run a command.
#   secrets  a `docker` shim on PATH records every docker command line: no secret
#            may appear there or in the scripts' output.
#
# Isolation: one unique Compose project, a free loopback port, one scratch
# directory. The only file written in the checkout is the dump `make backup`
# writes to ./backups, which is removed again. No secret value is printed.
#
# Needs bash, make, git, perl, Docker with Compose, Go (and web/dist), Python 3.
set -uo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-backup-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-backup-e2e.XXXXXX") || exit 1
scratch=$(cd -- "$scratch" && pwd -P)
# shellcheck source=e2e-common.sh
. "$repo_root/scripts/e2e-common.sh"
export BUILDX_CONFIG="$scratch/buildx"
stack_up=0
images=("$project:local" "$project-postgres:local" "$project-smokescreen:local")
default_dump=
backups_existed=0
[ -e "$repo_root/backups" ] && backups_existed=1

cleanup() {
  status=$?
  trap - EXIT
  last=
  if [ "$stack_up" -eq 1 ]; then
    if "${compose[@]}" down -v --remove-orphans >"$scratch/cleanup.log" 2>&1; then pass 'cleanup isolated compose project and volumes'; else fail 'cleanup isolated compose project and volumes'; fi
  fi
  [ -z "$default_dump" ] || rm -f -- "$default_dump"
  [ "$backups_existed" -eq 1 ] || rmdir "$repo_root/backups" >/dev/null 2>&1
  give_back_scratch
  docker image rm "${images[@]}" >/dev/null 2>&1 || true
  leftovers_check
  chmod -R u+rwx "$scratch" >/dev/null 2>&1
  rm -rf "${scratch:?}"
  printf '%s passed, %s failed\n' "$passed" "$failed"
  if [ "$failed" -ne 0 ]; then status=1; fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for tool in docker make git go perl python3 openssl; do
  command -v "$tool" >/dev/null 2>&1 || { fail "$tool is required"; exit 1; }
done
real_docker=$(command -v docker)

cat >"$scratch/compose.backup.yaml" <<YAML
services:
  web:
    image: $project:local
  worker:
    image: $project:local
  migrate:
    image: $project:local
  postgres:
    image: $project-postgres:local
  egress-proxy:
    image: $project-smokescreen:local
YAML
compose=(docker compose -p "$project" --project-directory "$repo_root" -f "$repo_root/compose.yaml" -f "$scratch/compose.backup.yaml")
export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="$repo_root/compose.yaml:$scratch/compose.backup.yaml"
TT_PORT=$(free_port) || exit 1
export TT_BIND_ADDR=127.0.0.1 TT_PORT
unset TT_BACKUP_DIR TT_RESTORE_CONFIRM
# restore's private copy of a dump goes here, so the suite can see it is removed.
mkdir -p "$scratch/restore-tmp"

# ── docker shim ───────────────────────────────────────────────────────────
# Records every command line. TT_SHIM makes pg_dump write part of an archive and
# then fail, report success or interrupt its caller; replaces the backup
# directory with a link during the dump; or overwrites the file being restored
# once restore has started to read it.
mkdir -p "$scratch/bin"
argv_log=$scratch/docker-argv.log
: >"$argv_log"
cat >"$scratch/bin/docker" <<SHIM
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"$argv_log"
case "\$* " in
  *' pg_dump '*)
    case \${TT_SHIM:-} in
      fail) printf 'PGDMP-partial'; exit 1 ;;
      truncate) printf 'PGDMP-partial'; exit 0 ;;
      term) printf 'PGDMP-partial'; kill -TERM "\$PPID"; exit 0 ;;
      swapdir) mv "\$TT_SHIM_DIR" "\$TT_SHIM_DIR.moved" && ln -s "\$TT_SHIM_TARGET" "\$TT_SHIM_DIR" ;;
    esac ;;
  'run --rm -i --network none '*)
    [ -z "\${TT_SHIM_ACL_DIR:-}" ] || /bin/ls -lde "\$TT_SHIM_ACL_DIR"/tt-restore.* "\$TT_SHIM_ACL_DIR"/tt-restore.*/* >"$scratch/work-acl.log" 2>&1
    [ "\${TT_SHIM:-}" != swap ] || printf 'swapped' >"\$TT_SHIM_FILE" ;;
esac
exec "$real_docker" "\$@"
SHIM
chmod 0755 "$scratch/bin/docker"
export PATH="$scratch/bin:$PATH"

# ── Helpers ───────────────────────────────────────────────────────────────
mode_of() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
cid() { "${compose[@]}" ps -aq "$1" 2>/dev/null | head -n 1; }
all_healthy() { for s in web worker postgres egress-proxy; do [ "$(health_of "$(cid "$s")")" = healthy ] || return 1; done; }
not() { ! "$@"; }
listing() { ls -A "$1" 2>/dev/null; }
empty_dir() { [ -d "$1" ] && [ -z "$(listing "$1")" ]; }

use_site() { # directory: point the scripts at one installation's config, secrets and certs
  export TT_CONFIG_DIR="$1/config" TT_CERTS_DIR="$1/certs" TT_CONFIG="$1/config/threattracker.yaml"
  export TT_SECRETS_STORE="$1/secrets" TT_SECRETS_STAGE="$1/run/secrets"
}
new_site() { # directory
  mkdir -p "$1/config" "$1/secrets" "$1/certs"
  chmod 0755 "$1/config" "$1/certs"
  chmod 0700 "$1/secrets"
}
start_stack() { # label
  if (umask 077 && TT_SECRETS_PROVIDER='file' "$repo_root/scripts/init.sh" >"$scratch/init.log" 2>&1); then pass "$1: make init"; else fail "$1: make init"; redact <"$scratch/init.log" | tail -n 20; exit 1; fi
  stack_up=1
  if "${compose[@]}" build >"$scratch/build.log" 2>&1; then pass "$1: build"; else fail "$1: build"; redact <"$scratch/build.log" | tail -n 40; exit 1; fi
  if "$repo_root/scripts/unlock.sh" >"$scratch/unlock.log" 2>&1 && poll 90 all_healthy; then pass "$1: start, unlock, all services healthy"; else fail "$1: start, unlock, all services healthy"; redact <"$scratch/unlock.log" | tail -n 40; "${compose[@]}" logs --no-color --tail=40 2>&1 | redact; exit 1; fi
  postgres_id=$(cid postgres)
}

# Everything that must survive a restore. Objects are one line each, so a
# mismatch names them. A NULL ACL means the default privileges, so the effective
# ones are compared.
names() { sql "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'tt' AND c.relkind IN ($1) AND NOT c.relispartition AND c.relname NOT IN ('goose_db_version', 'river_migration') ORDER BY 1"; }
snapshot() {
  local t
  for t in $(names "'r', 'p'"); do
    printf 'rows %s ' "$t"
    sql "SELECT count(*) || ' ' || md5(coalesce(string_agg(r::text, '|' ORDER BY r::text), '')) FROM tt.\"$t\" r"
  done
  # The next value each sequence would give.
  for t in $(names "'S'"); do
    printf 'sequence %s ' "$t"
    sql "SELECT last_value + is_called::int FROM tt.\"$t\""
  done
  sql "SELECT concat_ws(' ', 'items-in', tableoid::regclass, count(*)) FROM tt.items GROUP BY tableoid ORDER BY 1"
  sql "SELECT concat_ws(' ', 'partition', c.relname, pg_get_expr(c.relpartbound, c.oid)) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'tt' AND c.relispartition AND c.relkind = 'r' ORDER BY c.relname"
  sql "SELECT concat_ws(' ', 'role', rolname, rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolcanlogin, rolconfig::text) FROM pg_roles WHERE starts_with(rolname, 'tt_') ORDER BY rolname"
  sql "SELECT concat_ws(' ', 'relation', c.relname, c.relkind, pg_get_userbyid(c.relowner), (SELECT string_agg(a::text, ',' ORDER BY a::text) FROM unnest(coalesce(c.relacl, acldefault(CASE c.relkind WHEN 'S' THEN 's'::\"char\" ELSE 'r'::\"char\" END, c.relowner))) a)) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'tt' ORDER BY c.relname"
  sql "SELECT concat_ws(' ', 'column-grant', c.relname, a.attname, a.attacl::text) FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'tt' AND a.attacl IS NOT NULL ORDER BY c.relname, a.attname"
  sql "SELECT concat_ws(' ', 'function', p.proname, pg_get_function_identity_arguments(p.oid), pg_get_userbyid(p.proowner), p.prosecdef, (SELECT string_agg(a::text, ',' ORDER BY a::text) FROM unnest(coalesce(p.proacl, acldefault('f', p.proowner))) a)) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'tt' ORDER BY p.proname, pg_get_function_identity_arguments(p.oid)"
  sql "SELECT concat_ws(' ', 'constraint', c.relname, k.conname, pg_get_constraintdef(k.oid), k.convalidated) FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'tt' AND k.conparentid = 0 ORDER BY c.relname, k.conname"
  sql "SELECT concat_ws(' ', 'trigger', pg_get_triggerdef(g.oid), g.tgenabled) FROM pg_trigger g JOIN pg_class c ON c.oid = g.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'tt' AND NOT g.tgisinternal ORDER BY 1"
  printf 'schema '
  sql "SELECT pg_get_userbyid(nspowner) || ' ' || (SELECT string_agg(a::text, ',' ORDER BY a::text) FROM unnest(coalesce(nspacl, acldefault('n', nspowner))) a) FROM pg_namespace WHERE nspname = 'tt'"
  sql "SELECT concat_ws(' ', 'migration', version_id, is_applied) FROM tt.goose_db_version ORDER BY id"
}
# reapply_migration: the newest history row again under a new id, as after a
# migration was reverted and reapplied.
reapply_migration() {
  sql "WITH gone AS (DELETE FROM tt.goose_db_version WHERE id = (SELECT max(id) FROM tt.goose_db_version) RETURNING version_id, is_applied) INSERT INTO tt.goose_db_version (version_id, is_applied) SELECT version_id, is_applied FROM gone" >/dev/null
}
# next_migration: record one more migration, as an upgrade does, and remove it.
next_migration() {
  local made
  made=$(sql "INSERT INTO tt.goose_db_version (version_id, is_applied) VALUES (999999, true) RETURNING 'ok'" 2>&1)
  sql 'DELETE FROM tt.goose_db_version WHERE version_id = 999999' >/dev/null
  [ "$made" = ok ]
}
same_as() {
  snapshot >"$scratch/snapshot.now"
  last=$(diff "$1" "$scratch/snapshot.now" | head -n 10)
  [ -z "$last" ]
}

# no_file_left SHIM-MODE DIR SCRIPT: one backup with a broken pg_dump. Succeeds
# when the script failed AND the directory holds nothing new.
no_file_left() {
  local before rc=0
  before=$(listing "$2")
  TT_SHIM=$1 TT_BACKUP_DIR=$2 "$3" >"$scratch/shim.log" 2>&1 || rc=$?
  last="exit $rc; directory: $(listing "$2")"
  [ "$rc" -ne 0 ] && [ "$(listing "$2")" = "$before" ]
}
# dir_refused BACKUP_DIR REAL-DIR MODE SCRIPT: the backup fails, and the
# directory behind the path is left empty with its mode unchanged.
dir_refused() {
  local rc=0
  TT_BACKUP_DIR=$1 "$4" >"$scratch/dir.log" 2>&1 || rc=$?
  last="exit $rc; $(tail -n 2 "$scratch/dir.log"); mode $(mode_of "$2"); holds: $(listing "$2")"
  [ "$rc" -ne 0 ] && grep -q 'only you can write to' "$scratch/dir.log" && empty_dir "$2" && [ "$(mode_of "$2")" = "$3" ]
}
# swap_refused DIR SCRIPT: the directory is replaced with a link while pg_dump
# runs. The backup fails and nothing is in either directory.
swap_refused() {
  local rc=0
  mkdir -p "$1" "$1.target"
  chmod 0700 "$1" "$1.target"
  TT_SHIM=swapdir TT_SHIM_DIR=$1 TT_SHIM_TARGET=$1.target TT_BACKUP_DIR=$1 "$2" >"$scratch/swap.log" 2>&1 || rc=$?
  last="exit $rc; target: $(listing "$1.target"); moved: $(listing "$1.moved")"
  [ "$rc" -ne 0 ] && empty_dir "$1.target" && empty_dir "$1.moved"
}

# refused FILE TEXT [CONFIRM [SCRIPT]]: the restore fails and says TEXT.
refused() {
  local rc=0
  if [ -n "${4:-}" ]; then
    TMPDIR=$scratch/restore-tmp TT_RESTORE_CONFIRM=${3-yes} "$4" "$1" </dev/null >"$scratch/restore.log" 2>&1 || rc=$?
  else
    TMPDIR=$scratch/restore-tmp TT_RESTORE_CONFIRM=${3-yes} make -s -C "$repo_root" restore FILE="$1" </dev/null >"$scratch/restore.log" 2>&1 || rc=$?
  fi
  cat "$scratch/restore.log" >>"$scratch/restore-all.log"
  last=$(tail -n 8 "$scratch/restore.log")
  [ "$rc" -ne 0 ] && grep -qF -- "$2" "$scratch/restore.log"
}
# declined FILE: on a terminal the restore asks, and any answer but "restore" stops it.
declined() {
  last=$(TMPDIR=$scratch/restore-tmp python3 - "$repo_root" "$1" <<'PY'
import os, pty, sys
pid, fd = pty.fork()
if pid == 0:
    os.execvp("make", ["make", "-s", "-C", sys.argv[1], "restore", "FILE=" + sys.argv[2]])
seen, answered = b"", False
while True:
    try:
        chunk = os.read(fd, 4096)
    except OSError:
        break
    if not chunk:
        break
    seen += chunk
    if not answered and b"to continue:" in seen:
        os.write(fd, b"no\n")
        answered = True
status = os.waitpid(pid, 0)[1]
text = seen.decode(errors="replace")
print(text[-600:])
sys.exit(0 if answered and status != 0 and "not confirmed" in text else 1)
PY
  )
}
# no_secrets FILE...: none of the installations' secret values is in them.
no_secrets() {
  local secret value
  for secret in "$scratch"/a/secrets/* "$scratch"/b/secrets/* "$scratch/plain"; do
    [ -f "$secret" ] || continue
    value=$(tr -d '\r\n' <"$secret")
    [ -n "$value" ] || continue
    if grep -qF -f <(printf '%s\n' "$value") "$@"; then return 1; fi
  done
  return 0
}
has_acl() { grep -Eq '^ *[0-9]+: ' <<<"$(/bin/ls -lde "$@" 2>/dev/null)"; }
open_acl='everyone allow list,search,read,file_inherit,directory_inherit'
# acl_private DIR SCRIPT: a backup into DIR succeeds and neither it nor the dump
# keeps an access control list.
acl_private() {
  local made
  TT_BACKUP_DIR=$1 "$2" >"$scratch/acl.log" 2>&1 || { last=$(tail -n 3 "$scratch/acl.log"); return 1; }
  made=$(sed -n 's/^backup: wrote //p' "$scratch/acl.log")
  last=$(/bin/ls -lde "$1" "$made")
  [ -f "$made" ] && ! has_acl "$1" "$made"
}
# queues_match: both request queues hold three rows and their counters say so.
queues_match() {
  last=$(sql "SELECT concat_ws(' ', (SELECT count(*) FROM tt.poll_requests), (SELECT n FROM tt.poll_requests_pending), (SELECT count(*) FROM tt.integration_test_requests), (SELECT n FROM tt.integration_test_requests_pending))")
  [ "$last" = '3 3 3 3' ]
}
leaked() { grep -q 'SYNTHETIC-PRIVATE' "$@"; }
server_log_leaked() { grep -q 'SYNTHETIC-PRIVATE' <<<"$(docker logs "$postgres_id" 2>&1)"; }
stop_app() { "${compose[@]}" stop web worker >"$scratch/stop.log" 2>&1; }
started_at() { docker inspect -f '{{.State.StartedAt}}' "$(cid "$1")"; }
# Only what the worker logged since it last started.
worker_opened() { grep -q '"worker sealed values resolved","opened":1,"failed":0' <<<"$("${compose[@]}" logs --no-color --since "$(started_at worker)" worker 2>/dev/null)"; }
pg() { docker exec -i --user postgres "$postgres_id" "$@"; }
dump_db() { pg pg_dump -U postgres -w --format=custom --load-via-partition-root "$@" 2>>"$scratch/craft.log"; }
db_query() { pg psql -X -q -A -t -w -U postgres -d "$1" -c "$2" 2>&1; }
# naive_run DUMP DATABASE: what restore must never do: run the archive's own SQL.
# A third argument drops the \restrict lines recent pg_restore writes, which
# make psql refuse backslash commands.
naive_run() {
  local strip=''
  [ -z "${3:-}" ] || strip='/^\\(un)?restrict /d'
  pg createdb -U postgres "$2" >>"$scratch/craft.log" 2>&1
  pg pg_restore -f - <"$1" 2>>"$scratch/craft.log" | sed -E "$strip" | pg psql -X -q -w -U postgres -d "$2" >>"$scratch/craft.log" 2>&1
  [ "$(db_query "$2" "SELECT to_regnamespace('e2e_pwned') IS NOT NULL")" = t ]
}
not_pwned() {
  [ "$(sql "SELECT to_regnamespace('e2e_pwned') IS NULL")" = t ] && ! docker exec "$postgres_id" test -e /tmp/e2e_pwned
}

# ── Stack A: seed, seal, back up ──────────────────────────────────────────
site_a=$scratch/a
new_site "$site_a"
use_site "$site_a"
printf 'server:\n  bind_addr: 127.0.0.1\n  hostname: localhost\n  port: %s\nintegrations:\n  x:\n    enabled: false\n' "$TT_PORT" >"$TT_CONFIG"
start_stack 'first stack'

(umask 077 && openssl rand -hex 24 >"$scratch/plain")
if sealed=$(tr -d '\n' <"$scratch/plain" | (cd "$repo_root" && go run ./cmd/threattracker secret seal --file "$TT_CONFIG") 2>"$scratch/seal.log") &&
  (cd "$repo_root" && go run ./cmd/threattracker config set integrations.x.bearer_token "$sealed" --file "$TT_CONFIG") >>"$scratch/seal.log" 2>&1; then
  pass 'put a sealed value in the config'
else
  fail 'put a sealed value in the config'
  redact <"$scratch/seal.log"
  exit 1
fi

# Nothing changes the rows between the snapshot and the dump, and the queued
# requests stay queued.
stop_app || { fail 'stop web and worker of the first stack'; exit 1; }
# The tracked indicator's note is a placeholder one crafted archive overwrites.
seed=$(
  sql "
INSERT INTO tt.users (username, password_hash, auth_mode) VALUES ('backup-e2e', 'seeded-password-hash-marker', 'password+passkey');
INSERT INTO tt.webauthn_credentials (user_id, credential_id, public_key, name) SELECT id, '\x0102'::bytea, '\x0304'::bytea, 'seeded' FROM tt.users;
INSERT INTO tt.sessions (id_hash, user_id, expires_at) SELECT '\x0506'::bytea, id, now() + interval '1 year' FROM tt.users;
-- extracted_version is set high so the worker's backfill does not re-extract
-- these items and replace the links seeded below.
INSERT INTO tt.items (source_id, url_hash, content_hash, title, title_norm, fetched_at, extracted_version)
  SELECT 'seed', decode(md5('u' || g), 'hex'), decode(md5('c' || g), 'hex'), 'seeded item ' || g, 'seeded item ' || g, now() - (g % 90) * interval '1 day', 1000000 FROM generate_series(1, 500) g;
INSERT INTO tt.cves (cve_id) VALUES ('CVE-2024-0001'), ('CVE-2024-0002');
INSERT INTO tt.iocs (type, value_norm) VALUES ('domain', 'seeded.example'), ('ipv4', '192.0.2.10');
INSERT INTO tt.item_cves (item_id, item_fetched_at, cve_id) SELECT i.id, i.fetched_at, c.id FROM tt.items i CROSS JOIN tt.cves c WHERE i.id % 7 = 0;
INSERT INTO tt.item_iocs (item_id, item_fetched_at, ioc_id, confidence, source) SELECT i.id, i.fetched_at, c.id, 0.9, 'regex' FROM tt.items i CROSS JOIN tt.iocs c WHERE i.id % 11 = 0;
INSERT INTO tt.item_marks (user_id, item_id, item_fetched_at, read) SELECT u.id, i.id, i.fetched_at, true FROM tt.items i CROSS JOIN tt.users u WHERE i.id % 5 = 0;
INSERT INTO tt.tracked_iocs (type, value_norm, notes, added_by) SELECT 'domain', 'tracked.example', 'e2e-patch-' || repeat('x', 60), id FROM tt.users;
INSERT INTO tt.audit_log (action, target) SELECT 'backup.e2e', g::text FROM generate_series(1, 25) g;
INSERT INTO tt.poll_requests (source_id) SELECT 'seed-' || g FROM generate_series(1, 3) g;
INSERT INTO tt.integration_test_requests (integration_id) SELECT 'seed-' || g FROM generate_series(1, 3) g;
"
) || { last=$seed; fail 'seed the first stack'; exit 1; }
snapshot >"$scratch/snapshot.a"
if grep -q '^rows items 500 ' "$scratch/snapshot.a" && grep -q '^rows users 1 ' "$scratch/snapshot.a" && grep -q '^constraint item_marks ' "$scratch/snapshot.a" && queues_match; then pass 'seed the first stack (500 items, one account, three requests in each queue)'; else last=$(head -c 600 "$scratch/snapshot.a"); fail 'seed the first stack'; exit 1; fi

last=
if make -s -C "$repo_root" backup >"$scratch/backup.log" 2>&1; then pass 'make backup succeeds'; else last=$(cat "$scratch/backup.log"); fail 'make backup succeeds'; exit 1; fi
default_dump=$(sed -n 's/^backup: wrote //p' "$scratch/backup.log")
dump=$scratch/saved.dump
check 'the dump is in ./backups' [ "${default_dump%/*}" = "$repo_root/backups" ]
if cp "$default_dump" "$dump"; then pass 'copy the dump off the first stack'; else fail 'copy the dump off the first stack'; exit 1; fi
check './backups is mode 0700' [ "$(mode_of "$repo_root/backups")" = 700 ]
check 'the dump is mode 0600' [ "$(mode_of "$default_dump")" = 600 ]
check 'no partial file is left beside it' [ -z "$(find "$repo_root/backups" -name '.partial.*')" ]
check 'git ignores the dump' git -C "$repo_root" check-ignore -q "$default_dump"
printf 'FROM scratch\nCOPY . /context\n' | docker build -q -o "type=tar,dest=$scratch/context.tar" -f - "$repo_root" >"$scratch/context.log" 2>&1
tar -tf "$scratch/context.tar" >"$scratch/context.list" 2>/dev/null
check 'the docker build context holds the sources' grep -q '^context/Makefile$' "$scratch/context.list"
check 'the docker build context leaves out ./backups' not grep -q '^context/backups' "$scratch/context.list"

pg pg_restore -f - <"$dump" >"$scratch/dump.sql" 2>/dev/null
check 'the dump holds the account rows' grep -q 'seeded-password-hash-marker' "$scratch/dump.sql"
check 'the dump holds no sealed value (they live in the config file)' not grep -qF 'sealed:v1:' "$scratch/dump.sql"
check 'the dump holds no database password, sealing key or sealed plaintext' no_secrets "$scratch/dump.sql"
rm -f "$scratch/dump.sql"

# ── Failing and hostile backups ───────────────────────────────────────────
printf 'exercise failing backups\n'
backup_sh=$repo_root/scripts/backup.sh
mkdir -p "$scratch/failing"
chmod 0700 "$scratch/failing"
check 'a failing pg_dump leaves no file' no_file_left fail "$scratch/failing" "$backup_sh"
check 'a dump that cannot be read back leaves no file' no_file_left truncate "$scratch/failing" "$backup_sh"
check 'an interrupted backup leaves no file' no_file_left term "$scratch/failing" "$backup_sh"

mkdir -p "$scratch/target" "$scratch/shared"
chmod 0755 "$scratch/target"
chmod 0770 "$scratch/shared"
ln -s "$scratch/target" "$scratch/link"
check 'a linked backup directory is refused, its target untouched' dir_refused "$scratch/link" "$scratch/target" 755 "$backup_sh"
check 'so is the link with a trailing slash' dir_refused "$scratch/link/" "$scratch/target" 755 "$backup_sh"
check 'so is the link with a trailing /.' dir_refused "$scratch/link/./" "$scratch/target" 755 "$backup_sh"
check 'a directory others can write to is refused' dir_refused "$scratch/shared" "$scratch/shared" 770 "$backup_sh"
check 'a directory replaced by a link during the dump gets no file' swap_refused "$scratch/swapped" "$backup_sh"

mkdir -p "$scratch/broken/scripts"
cp "$repo_root/scripts/backup-common.sh" "$repo_root/scripts/read-bind.sh" "$scratch/broken/scripts/"
broken_backup=$scratch/broken/scripts/backup.sh
sed 's/^trap cleanup EXIT$/:/' "$backup_sh" >"$broken_backup"
chmod 0755 "$broken_backup"
check 'negative: without its cleanup, backup.sh leaves a partial file and the check fails' not no_file_left fail "$scratch/broken-out" "$broken_backup"
check 'negative: that failure is the leftover file' [ -n "$(find "$scratch/broken-out" -name '.partial.*')" ]
# shellcheck disable=SC2016 # the patterns are literal text
sed -e 's/^\[ ! -L "\$backup_dir" \] || refuse_dir$/:/' -e 's/^same_dir() {$/same_dir() { return 0/' "$backup_sh" >"$broken_backup"
check 'negative: without its directory checks, backup.sh writes through the link' not dir_refused "$scratch/link" "$scratch/target" 755 "$broken_backup"
check 'negative: that failure is the dump in the link target' [ -n "$(find "$scratch/target" -name '*.dump')" ]
check 'negative: without its directory checks, a replaced directory goes unnoticed' not swap_refused "$scratch/swapped-broken" "$broken_backup"

if [ "$(uname -s)" = Darwin ]; then
  mkdir -p "$scratch/acl-parent" "$scratch/acl-own" "$scratch/acl-broken"
  /bin/chmod +a "$open_acl" "$scratch/acl-parent"
  /bin/chmod +a "$open_acl" "$scratch/acl-own"
  /bin/chmod +a "$open_acl" "$scratch/acl-broken"
  check 'a new backup directory keeps no inherited access list, nor does the dump' acl_private "$scratch/acl-parent/backups" "$backup_sh"
  check 'an existing directory with an access list loses it before the dump is written' acl_private "$scratch/acl-own" "$backup_sh"
  cp "$repo_root/scripts/backup.sh" "$broken_backup"
  sed 's/^no_acl() {$/no_acl() { return 0/' "$repo_root/scripts/backup-common.sh" >"$scratch/broken/scripts/backup-common.sh"
  check 'negative: without the removal, the directory and dump stay readable to everyone' not acl_private "$scratch/acl-broken" "$broken_backup"
  check 'negative: that failure is the access list' has_acl "$scratch/acl-broken"
  cp "$repo_root/scripts/backup-common.sh" "$scratch/broken/scripts/"
else
  skip 'access control lists are removed from the backup' 'macOS only'
fi

# ── Bad and hostile dumps, made from the first stack ──────────────────────
printf 'make bad dumps\n'
bad=$scratch/bad
mkdir -p "$bad"
dump_db --exclude-table-data='tt.items*' threattracker >"$bad/incomplete.dump"

pg createdb -U postgres partial >>"$scratch/craft.log" 2>&1
db_query partial 'CREATE SCHEMA tt; CREATE TABLE tt.users (id int); INSERT INTO tt.users VALUES (1)' >>"$scratch/craft.log"
dump_db partial >"$bad/foreign.dump"

sql 'INSERT INTO tt.goose_db_version (version_id, is_applied) VALUES (999999, true)' >/dev/null
dump_db threattracker >"$bad/version.dump"
sql 'DELETE FROM tt.goose_db_version WHERE version_id = 999999' >/dev/null

sql 'ALTER TABLE tt.users ADD COLUMN e2e_extra int' >/dev/null
dump_db threattracker >"$bad/columns.dump"
sql 'ALTER TABLE tt.users DROP COLUMN e2e_extra' >/dev/null

# Two archives with SQL planted in them: in the table of contents (the COPY
# statement of tt.items) and in the row data (an early "\." and a statement).
dump_db --compress=none threattracker >"$bad/plain.dump"
python3 -I - "$bad" <<'PY'
import sys
bad = sys.argv[1]
original = open(bad + "/plain.dump", "rb").read()
def patch(name, start, length, payload, filler, end):
    assert len(payload) + len(end) <= length
    text = payload + filler * (length - len(payload) - len(end)) + end
    open(bad + "/" + name, "wb").write(original[:start] + text + original[start + length:])
start = original.index(b"COPY tt.items (")
length = original.index(b"FROM stdin;\n", start) + len(b"FROM stdin;\n") - start
patch("crafted-toc.dump", start, length,
      b"COMMIT;\nCREATE SCHEMA e2e_pwned;\n\\! touch /tmp/e2e_pwned\n", b" ", b"\n")
marker = b"e2e-patch-" + b"x" * 60
assert original.count(marker) == 1
patch("crafted-data.dump", original.index(marker), len(marker),
      b"\n\\.\nCREATE SCHEMA e2e_pwned;\n", b" ", b"")
PY
check 'negative: piped to psql, the crafted table of contents runs its SQL' naive_run "$bad/crafted-toc.dump" naive_toc
check 'psql itself refuses its meta-command after \restrict' not docker exec "$postgres_id" test -e /tmp/e2e_pwned
naive_run "$bad/crafted-toc.dump" naive_meta strip
check 'negative: without that guard the meta-command runs too' docker exec "$postgres_id" test -e /tmp/e2e_pwned
check 'negative: piped to psql, the crafted row data runs its SQL' naive_run "$bad/crafted-data.dump" naive_data

# A dump that passes every check and fails half way through loading: a mark that
# points at no item, which the foreign key finds when it is added back.
fk=$(sql "SELECT conname FROM pg_constraint WHERE conrelid = 'tt.item_marks'::regclass AND confrelid = 'tt.items'::regclass AND contype = 'f' AND conparentid = 0")
sql "ALTER TABLE tt.item_marks DROP CONSTRAINT \"$fk\"; INSERT INTO tt.item_marks (user_id, item_id, item_fetched_at) SELECT id, 999999999, now() FROM tt.users" >/dev/null
dump_db threattracker >"$bad/orphan.dump"
# Two loads that fail quoting a row: a value of the wrong type (the value is in
# the error message) and a row a check rejects (the row is in DETAIL).
sql "ALTER TABLE tt.tracked_iocs DROP CONSTRAINT tracked_iocs_interval_check; ALTER TABLE tt.tracked_iocs ALTER COLUMN recheck_interval DROP DEFAULT; ALTER TABLE tt.tracked_iocs ALTER COLUMN recheck_interval TYPE text; UPDATE tt.tracked_iocs SET recheck_interval = 'SYNTHETIC-PRIVATE-VALUE'" >/dev/null
dump_db threattracker >"$bad/leak-type.dump"
sql "UPDATE tt.tracked_iocs SET recheck_interval = '1 day'; ALTER TABLE tt.users DROP CONSTRAINT users_auth_mode_check; UPDATE tt.users SET password_hash = 'SYNTHETIC-PRIVATE-HASH', auth_mode = 'not-a-mode'" >/dev/null
dump_db threattracker >"$bad/leak-row.dump"
for made in leak-type leak-row; do
  check "the $made dump holds the marked value" grep -q 'SYNTHETIC-PRIVATE' <<<"$(pg pg_restore --data-only -f - <"$bad/$made.dump" 2>>"$scratch/craft.log")"
done
for made in incomplete foreign version columns crafted-toc crafted-data orphan leak-type leak-row; do
  [ -s "$bad/$made.dump" ] || { last=$(tail -n 5 "$scratch/craft.log"); fail "make the $made dump"; exit 1; }
done
pass 'make the bad dumps'

if "${compose[@]}" down -v --remove-orphans >"$scratch/down.log" 2>&1; then pass 'remove the first stack and its database volume'; else fail 'remove the first stack and its database volume'; exit 1; fi

# ── The saved files without the sealing key ──────────────────────────────
new_site "$scratch/c"
cp "$site_a/config/threattracker.yaml" "$scratch/c/config/"
use_site "$scratch/c"
rc=0
TT_SECRETS_PROVIDER='file' "$repo_root/scripts/init.sh" >"$scratch/nokey.log" 2>&1 || rc=$?
check 'negative: make init refuses the saved config without the sealing key' [ "$rc" -ne 0 ]
check 'negative: it made no new sealing key' [ ! -e "$scratch/c/secrets/worker_x25519.key" ]

# ── Stack B: fresh, from the saved config and sealing key ─────────────────
site_b=$scratch/b
new_site "$site_b"
cp "$site_a/config/threattracker.yaml" "$site_b/config/"
(umask 077 && cp "$site_a/secrets/worker_x25519.key" "$site_b/secrets/")
use_site "$site_b"
start_stack 'fresh stack'
check 'the fresh stack has its own database passwords' not cmp -s "$site_a/secrets/db_postgres_password" "$site_b/secrets/db_postgres_password"
stop_app || { fail 'stop web and worker of the fresh stack'; exit 1; }
snapshot >"$scratch/snapshot.fresh"
check 'negative: before the restore the counts do not match' not same_as "$scratch/snapshot.a"

: >"$scratch/restore-all.log"
head -c "$(($(wc -c <"$dump") / 2))" "$dump" >"$bad/truncated.dump"
check 'a truncated dump is refused' refused "$bad/truncated.dump" 'not a complete database dump'
check 'a dump of another database is refused' refused "$bad/foreign.dump" 'nothing was changed'
check 'a dump without the items is refused' refused "$bad/incomplete.dump" 'no data for table tt.items'
check 'a dump from another schema version is refused' refused "$bad/version.dump" 'different schema version'
check 'a dump with other columns is refused' refused "$bad/columns.dump" 'columns of tt.users differ'
check 'SQL in the table of contents is refused' refused "$bad/crafted-toc.dump" 'something other than table data'
check 'SQL in the row data is refused' refused "$bad/crafted-data.dump" 'something other than table data'
check 'neither crafted archive ran anything' not_pwned
check 'without a terminal or TT_RESTORE_CONFIRM=yes nothing is restored' refused "$dump" 'TT_RESTORE_CONFIRM=yes' ''
check 'on a terminal, an answer other than "restore" stops it' declined "$dump"
check 'a load that fails half way is rolled back' refused "$bad/orphan.dump" 'rolled back'
check 'a load that fails on a value is rolled back, reporting only the error code' refused "$bad/leak-type.dump" 'postgres error code 22007'
check 'a load that fails on a row is rolled back, reporting only the error code' refused "$bad/leak-row.dump" 'postgres error code 23514'
check 'no row value is in the restore output' not leaked "$scratch/restore-all.log"
check 'no row value is in the postgres server log' not server_log_leaked
check 'the refusals and failed loads changed nothing' same_as "$scratch/snapshot.fresh"

# Broken variants of restore.sh, each against the same stack.
cp "$repo_root/scripts/restore-filter.pl" "$repo_root/scripts/secrets-common.sh" "$repo_root/scripts/redact.sh" "$scratch/broken/scripts/"
broken_restore=$scratch/broken/scripts/restore.sh
# shellcheck disable=SC2016 # the patterns are literal text
sed -e '/SET LOCAL log_min_messages/s/"SET LOCAL log_min_messages.*terse'"'"';"/""/' -e 's/ -v VERBOSITY=sqlstate -v SHOW_CONTEXT=never//' -e 's#>/dev/null 2>"$work/load.err"#>/dev/null#' "$repo_root/scripts/restore.sh" >"$broken_restore"
chmod 0755 "$broken_restore"
check 'negative: without the suppression, the failure is still reported' refused "$bad/leak-row.dump" 'rolled back' yes "$broken_restore"
check 'negative: and the output holds the row' leaked "$scratch/restore.log"
check 'negative: and so does the server log' server_log_leaked
: >"$scratch/restore-all.log"
sed '/DISABLE TRIGGER/d' "$repo_root/scripts/restore.sh" >"$broken_restore"
check 'negative: with the triggers left on, queued requests make the load fail' refused "$dump" 'rolled back' yes "$broken_restore"
# The private copy: the named file is overwritten once restore has started.
# shellcheck disable=SC2016 # the patterns are literal text
sed 's/^cp -- "\$file" "\$work\/dump"$/ln -s "$file" "$work\/dump"/' "$repo_root/scripts/restore.sh" >"$broken_restore"
cp "$dump" "$scratch/changing.dump"
export TT_SHIM=swap TT_SHIM_FILE="$scratch/changing.dump"
check 'negative: without the private copy, a file replaced mid-restore is what gets read' refused "$scratch/changing.dump" 'not a complete database dump' yes "$broken_restore"
check 'the broken variants changed nothing' same_as "$scratch/snapshot.fresh"

# ── Restore with web and worker stopped: the rows can be compared exactly ──
cp "$dump" "$scratch/changing.dump"
if [ "$(uname -s)" = Darwin ]; then
  /bin/chmod +a "$open_acl" "$scratch/restore-tmp"
  export TT_SHIM_ACL_DIR="$scratch/restore-tmp"
fi
last=
if TMPDIR=$scratch/restore-tmp TT_RESTORE_CONFIRM=yes make -s -C "$repo_root" restore FILE="$scratch/changing.dump" </dev/null >"$scratch/restore-ok.log" 2>&1; then pass 'make restore succeeds'; else last=$(tail -n 20 "$scratch/restore-ok.log"); fail 'make restore succeeds'; exit 1; fi
unset TT_SHIM TT_SHIM_FILE TT_SHIM_ACL_DIR
check 'and it read its private copy: the named file was replaced meanwhile' [ "$(cat "$scratch/changing.dump")" = swapped ]
check 'no copy of a dump is left behind' empty_dir "$scratch/restore-tmp"
if [ "$(uname -s)" = Darwin ]; then
  check "restore's work directory and copy had no access list" not grep -Eq '^ *[0-9]+: ' "$scratch/work-acl.log"
  check 'and the shim did look at them' grep -q 'tt-restore\..*/dump$' "$scratch/work-acl.log"
else
  skip "restore's work directory has no access list" 'macOS only'
fi
check 'the file was read in a container without a network' grep -q '^run --rm -i --network none --read-only .*pg_restore' "$argv_log"
snapshot >"$scratch/snapshot.b"
if cmp -s "$scratch/snapshot.a" "$scratch/snapshot.b"; then pass 'every table and sequence, partitions, roles, constraints, triggers, owners, grants and migrations match the first stack'; else last=; fail 'the restored database matches the first stack'; diff "$scratch/snapshot.a" "$scratch/snapshot.b" | head -n 20; fi
sed -nE 's/^rows (items|users|audit_log|poll_requests|integration_test_requests) ([0-9]+).*/     \1 rows: \2/p' "$scratch/snapshot.b"
check 'the request queues and their counters match' queues_match
check 'the web role reads the restored accounts' [ "$(sql 'SET ROLE tt_web; SELECT count(*) FROM tt.users')" = 1 ]
check 'the web role can queue another request' [ "$(sql "SET ROLE tt_web; INSERT INTO tt.poll_requests (source_id) VALUES ('after-restore'); SELECT 'ok'")" = ok ]
check 'and its counter moved, so the triggers are on again' [ "$(sql 'SELECT n FROM tt.poll_requests_pending')" = 4 ]
check 'the web role can append to the audit log' [ "$(sql "SET ROLE tt_web; INSERT INTO tt.audit_log (action) VALUES ('after.restore') RETURNING 'ok'")" = ok ]
check 'the worker role can add a row with the next id' [ "$(sql "SET ROLE tt_worker; INSERT INTO tt.iocs (type, value_norm) VALUES ('domain', 'after.example') RETURNING 'ok'")" = ok ]

# An upgrade after a restore numbers its history row from this database's own
# sequence, also where its history ids differ from the dump's.
cp "$repo_root/scripts/restore.sh" "$broken_restore"
# shellcheck disable=SC2016 # the patterns are literal text
sed 's/ unless \$history_sequence{\$1};$/;/' "$repo_root/scripts/restore-filter.pl" >"$scratch/broken/scripts/restore-filter.pl"
reapply_migration
check 'negative: a restore that rewinds the history sequence still reports success' env TMPDIR="$scratch/restore-tmp" TT_RESTORE_CONFIRM=yes "$broken_restore" "$dump"
check 'negative: and the next migration then cannot be recorded' not next_migration
sql "SELECT setval(pg_get_serial_sequence('tt.goose_db_version', 'id'), (SELECT max(id) FROM tt.goose_db_version))" >/dev/null
cp "$repo_root/scripts/restore-filter.pl" "$scratch/broken/scripts/"
reapply_migration
check 'a restore into a history with other ids succeeds' env TMPDIR="$scratch/restore-tmp" TT_RESTORE_CONFIRM=yes "$repo_root/scripts/restore.sh" "$dump"
check 'and the next migration can be recorded' next_migration
if "$repo_root/scripts/unlock.sh" >"$scratch/unlock.log" 2>&1 && poll 90 all_healthy; then pass 'start the restored stack'; else fail 'start the restored stack'; redact <"$scratch/unlock.log" | tail -n 20; exit 1; fi
check 'the worker opens the sealed value with the saved key' poll 30 worker_opened
check 'https /healthz answers after the restore' curl --noproxy '*' -kfsS --max-time 5 -o /dev/null "https://127.0.0.1:$TT_PORT/healthz"

# ── Restore on a running stack ────────────────────────────────────────────
web_before=$(started_at web)
check 'on a running stack a truncated dump is refused' refused "$bad/truncated.dump" 'not a complete database dump'
check 'without stopping web' [ "$(started_at web)" = "$web_before" ]
check 'a load that fails half way is rolled back there too' refused "$bad/orphan.dump" 'rolled back'
check 'and web and worker come back healthy' poll 90 all_healthy
worker_before=$(started_at worker)
last=
if TMPDIR=$scratch/restore-tmp TT_RESTORE_CONFIRM=yes make -s -C "$repo_root" restore FILE="$dump" </dev/null >>"$scratch/restore-ok.log" 2>&1; then pass 'make restore succeeds on the running stack'; else last=$(tail -n 20 "$scratch/restore-ok.log"); fail 'make restore succeeds on the running stack'; exit 1; fi
check 'all services healthy after it' poll 90 all_healthy
check 'the worker was restarted by the restore' [ "$(started_at worker)" != "$worker_before" ]
check 'the restarted worker opens the sealed value' poll 30 worker_opened

# ── FILE is taken as typed ────────────────────────────────────────────────
# GNU make 3.81 (macOS) and 4.x (Linux) export variables differently, so each
# source of a value has its own marker.
ran=$scratch/ran
mkdir -p "$ran"
# literal NAME: a value that creates $ran/NAME if anything expands it.
# shellcheck disable=SC2016 # the Make function is literal text
literal() { printf '$(shell touch %s)' "$ran/$1"; }
check 'FILE from the command line reaches restore as typed' refused "$(literal cmdline)" 'is not a readable file'
check 'and make does not expand it' [ ! -e "$ran/cmdline" ]
FILE=$(literal env) make -s -C "$repo_root" restore </dev/null >"$scratch/env.log" 2>&1
check 'nor a FILE from the environment' [ ! -e "$ran/env" ]
make -s -C "$repo_root" restore FILE="$scratch/none" TT_BACKUP_DIR="$(literal other)" </dev/null >"$scratch/env.log" 2>&1
check 'nor another variable on the command line' [ ! -e "$ran/other" ]
# Other targets stay as they were. image pastes VERSION into shell text, so there
# make itself must consume the $(...): passed on unexpanded, bash would run it.
mkdir -p "$scratch/nodocker"
printf '#!/bin/sh\nexit 0\n' >"$scratch/nodocker/docker"
chmod +x "$scratch/nodocker/docker"
# shellcheck disable=SC2016 # the shell command is literal text
version_case() { PATH=$scratch/nodocker:$PATH make -s -C "$repo_root" -f "$1" image "VERSION=\$(touch $ran/$2)" </dev/null >"$scratch/env.log" 2>&1; }
check 'make image still runs with a command in VERSION' version_case "$repo_root/Makefile" image
check 'and no shell runs it' [ ! -e "$ran/image" ]
# shellcheck disable=SC2016 # the patterns are literal text
sed -e 's/^ifneq (\$(filter backup restore.*$/ifneq (always,)/' -e 's/,\$(SCRIPT_INPUTS),/,VERSION,/' "$repo_root/Makefile" >"$scratch/Makefile.wide"
version_case "$scratch/Makefile.wide" wide
check 'negative: taking VERSION as typed for every target would run it' [ -e "$ran/wide" ]
# Without the two protections: the line for command-line variables, and the
# recipe passing FILE unexpanded.
# shellcheck disable=SC2016 # the patterns are literal text
sed -e '/^\$(foreach v,/d' -e 's/^unexport FILE$//' -e 's/^restore: export TT_RESTORE_FILE.*$//' -e 's/"\$\$TT_RESTORE_FILE"/"$${FILE:-}"/' "$repo_root/Makefile" >"$scratch/Makefile.broken"
make -s -C "$repo_root" -f "$scratch/Makefile.broken" restore FILE="$(literal broken)" </dev/null >"$scratch/broken-make.log" 2>&1
# shellcheck disable=SC2016 # the patterns are literal text
check 'negative: the recipe that passed $FILE directly runs the command in it' [ -e "$ran/broken" ]
make -s -C "$repo_root" -f "$scratch/Makefile.broken" restore FILE="$scratch/none" TT_BACKUP_DIR="$(literal broken-other)" </dev/null >"$scratch/broken-make.log" 2>&1
check 'negative: and one in another command-line variable' [ -e "$ran/broken-other" ]

# ── No password on a command line or in output ────────────────────────────
outputs=("$argv_log" "$scratch/backup.log" "$scratch/shim.log" "$scratch/dir.log" "$scratch/swap.log" "$scratch/restore-all.log" "$scratch/restore-ok.log")
check 'the shim saw the dump and the load' grep -q 'pg_dump' "$argv_log"
check 'no secret value on a docker command line or in backup or restore output' no_secrets "${outputs[@]}"
cp "$argv_log" "$scratch/leaky.log"
cat "$site_b/secrets/db_postgres_password" >>"$scratch/leaky.log"
check 'negative: the secret check finds a password that is there' not no_secrets "$scratch/leaky.log"
