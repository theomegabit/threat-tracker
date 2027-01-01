#!/usr/bin/env bash
# End-to-end proof for backup and restore: `make backup-e2e`.
#
# A first stack is seeded and holds one sealed value in its config; `make backup`
# dumps it. The stack and its volume are then removed and a fresh stack is set up
# the way README "Backup and restore" says, from the saved config file and sealing
# key only (new database passwords). `make restore` loads the dump into it: row
# counts and contents, object owners, grants and triggers must match the first
# stack, and the worker must open the sealed value.
#
# Negative proofs: the fresh stack differs before the restore; a truncated dump,
# an unrelated dump, a missing confirmation and a load that fails half way change
# nothing; a failed, truncated or interrupted pg_dump leaves no file, and the
# same check fails against a backup.sh without its cleanup; `make init` refuses
# the saved config without the sealing key. A `docker` shim on PATH records every
# docker command line, so no secret may appear there or in the scripts' output.
#
# Isolation: one unique Compose project, a free loopback port, one scratch
# directory. The only file written in the checkout is the dump `make backup`
# writes to ./backups, which is removed again. No secret value is printed.
#
# Needs bash, make, git, Docker with Compose, Go (and web/dist), Python 3.
set -uo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
project="tt-backup-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-backup-e2e.XXXXXX") || exit 1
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
  rm -rf "$scratch"
  printf '%s passed, %s failed\n' "$passed" "$failed"
  if [ "$failed" -ne 0 ]; then status=1; fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for tool in docker make git go python3 openssl; do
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

# ── docker shim ───────────────────────────────────────────────────────────
# Records every command line. TT_SHIM makes pg_dump write part of an archive and
# then fail, report success, or interrupt the script that called it.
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
    esac ;;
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

# Everything that must survive a restore: rows (counts and a digest of stable
# columns), owners, grants, triggers and the migration version.
snapshot() {
  local t
  for t in users webauthn_credentials sessions iocs item_iocs cves item_cves item_marks tracked_iocs; do
    printf '%s ' "$t"
    sql "SELECT count(*) || ' ' || md5(coalesce(string_agg(r::text, '|' ORDER BY r::text), '')) FROM tt.$t r"
  done
  printf 'items '
  sql "SELECT count(*) || ' ' || md5(coalesce(string_agg(concat_ws(',', id, source_id, title, fetched_at, encode(url_hash, 'hex')), '|' ORDER BY id), '')) FROM tt.items"
  printf 'audit '
  sql "SELECT count(*) FROM tt.audit_log WHERE action = 'backup.e2e'"
  # One line per object, so a mismatch names it. A NULL ACL means the default
  # privileges, which pg_dump does not write out, so compare the effective ones.
  sql "SELECT concat_ws(' ', 'relation', c.relname, c.relkind, pg_get_userbyid(c.relowner), (SELECT string_agg(a::text, ',' ORDER BY a::text) FROM unnest(coalesce(c.relacl, acldefault(CASE c.relkind WHEN 'S' THEN 's'::\"char\" ELSE 'r'::\"char\" END, c.relowner))) a)) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'tt' ORDER BY c.relname"
  sql "SELECT concat_ws(' ', 'function', p.proname, pg_get_function_identity_arguments(p.oid), pg_get_userbyid(p.proowner), p.prosecdef, (SELECT string_agg(a::text, ',' ORDER BY a::text) FROM unnest(coalesce(p.proacl, acldefault('f', p.proowner))) a)) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'tt' ORDER BY p.proname, pg_get_function_identity_arguments(p.oid)"
  printf 'schema '
  sql "SELECT pg_get_userbyid(nspowner) || ' ' || (SELECT string_agg(a::text, ',' ORDER BY a::text) FROM unnest(coalesce(nspacl, acldefault('n', nspowner))) a) FROM pg_namespace WHERE nspname = 'tt'"
  printf 'triggers '
  sql "SELECT count(*) FROM pg_trigger g JOIN pg_class c ON c.oid = g.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'tt' AND NOT g.tgisinternal"
  printf 'migration '
  sql "SELECT max(version_id) FROM tt.goose_db_version"
}
same_as() { [ "$(snapshot)" = "$(cat "$1")" ]; }
listing() { ls -A "$1" 2>/dev/null; }

# run_backup SHIM-MODE DIR SCRIPT: one backup with a broken pg_dump. Succeeds
# when the script failed AND the directory holds nothing new.
no_file_left() {
  local before rc=0
  before=$(listing "$2")
  TT_SHIM=$1 TT_BACKUP_DIR=$2 "$3" >"$scratch/shim.log" 2>&1 || rc=$?
  last="exit $rc; directory: $(listing "$2")"
  [ "$rc" -ne 0 ] && [ "$(listing "$2")" = "$before" ]
}
# refused FILE TEXT [CONFIRM]: the restore fails, says TEXT.
refused() {
  local rc=0
  TT_RESTORE_CONFIRM=${3-yes} make -s -C "$repo_root" restore FILE="$1" </dev/null >"$scratch/restore.log" 2>&1 || rc=$?
  last=$(tail -n 8 "$scratch/restore.log")
  [ "$rc" -ne 0 ] && grep -qF -- "$2" "$scratch/restore.log"
}
# declined FILE: on a terminal the restore asks, and any answer but "restore" stops it.
declined() {
  last=$(python3 - "$repo_root" "$1" <<'PY'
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
INSERT INTO tt.tracked_iocs (type, value_norm, notes, added_by) SELECT 'domain', 'tracked.example', 'seeded note', id FROM tt.users;
INSERT INTO tt.audit_log (action, target) SELECT 'backup.e2e', g::text FROM generate_series(1, 25) g;
"
) || { last=$seed; fail 'seed the first stack'; exit 1; }
snapshot >"$scratch/snapshot.a"
if grep -q '^items 500 ' "$scratch/snapshot.a" && grep -q '^audit 25$' "$scratch/snapshot.a" && grep -q '^users 1 ' "$scratch/snapshot.a"; then pass 'seed the first stack (500 items, 25 audit rows, one account)'; else last=$(cat "$scratch/snapshot.a"); fail 'seed the first stack'; exit 1; fi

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

docker exec -i --user postgres "$postgres_id" pg_restore -f - <"$dump" >"$scratch/dump.sql" 2>/dev/null
check 'the dump holds the account rows' grep -q 'seeded-password-hash-marker' "$scratch/dump.sql"
check 'the dump holds no sealed value (they live in the config file)' not grep -qF 'sealed:v1:' "$scratch/dump.sql"
check 'the dump holds no database password, sealing key or sealed plaintext' no_secrets "$scratch/dump.sql"
rm -f "$scratch/dump.sql"

printf 'exercise failing backups\n'
mkdir -p "$scratch/failing"
check 'a failing pg_dump leaves no file' no_file_left fail "$scratch/failing" "$repo_root/scripts/backup.sh"
check 'a dump that cannot be read back leaves no file' no_file_left truncate "$scratch/failing" "$repo_root/scripts/backup.sh"
check 'an interrupted backup leaves no file' no_file_left term "$scratch/failing" "$repo_root/scripts/backup.sh"
mkdir -p "$scratch/broken/scripts"
cp "$repo_root/scripts/backup-common.sh" "$repo_root/scripts/read-bind.sh" "$scratch/broken/scripts/"
sed 's/^trap cleanup EXIT$/:/' "$repo_root/scripts/backup.sh" >"$scratch/broken/scripts/backup.sh"
chmod 0755 "$scratch/broken/scripts/backup.sh"
check 'negative: without its cleanup, backup.sh leaves a partial file and the check fails' not no_file_left fail "$scratch/broken-out" "$scratch/broken/scripts/backup.sh"
check 'negative: that failure is the leftover file' [ -n "$(find "$scratch/broken-out" -name '.partial.*')" ]

# A dump that reads fine and fails half way through loading: a table owned by a
# role the fresh database does not have.
sql 'CREATE ROLE e2e_ghost NOLOGIN; CREATE TABLE tt.zz_ghost (id int); ALTER TABLE tt.zz_ghost OWNER TO e2e_ghost;' >/dev/null
TT_BACKUP_DIR=$scratch/ghost "$repo_root/scripts/backup.sh" >"$scratch/ghost.log" 2>&1
ghost_dump=$(sed -n 's/^backup: wrote //p' "$scratch/ghost.log")
check 'make the dump that cannot be loaded' [ -n "$ghost_dump" ]
docker exec --user postgres "$postgres_id" pg_dump -U postgres -w --format=custom postgres >"$scratch/foreign.dump" 2>/dev/null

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
snapshot >"$scratch/snapshot.fresh"
check 'negative: before the restore the counts do not match' not same_as "$scratch/snapshot.a"

head -c "$(($(wc -c <"$dump") / 2))" "$dump" >"$scratch/truncated.dump"
web_before=$(docker inspect -f '{{.State.StartedAt}}' "$(cid web)")
check 'a truncated dump is refused' refused "$scratch/truncated.dump" 'not a complete database dump'
check 'a dump of another database is refused' refused "$scratch/foreign.dump" 'not a ThreatTracker backup'
check 'without a terminal or TT_RESTORE_CONFIRM=yes nothing is restored' refused "$dump" 'TT_RESTORE_CONFIRM=yes' ''
check 'on a terminal, an answer other than "restore" stops it' declined "$dump"
check 'the refusals changed nothing' same_as "$scratch/snapshot.fresh"
check 'the refusals did not restart web' [ "$(docker inspect -f '{{.State.StartedAt}}' "$(cid web)")" = "$web_before" ]
check 'a load that fails half way is rolled back' refused "$ghost_dump" 'rolled back'
check 'after the failed load the database is unchanged' same_as "$scratch/snapshot.fresh"
check 'after the failed load all services are healthy again' poll 90 all_healthy

last=
if TT_RESTORE_CONFIRM=yes make -s -C "$repo_root" restore FILE="$dump" </dev/null >"$scratch/restore-ok.log" 2>&1; then pass 'make restore succeeds'; else last=$(tail -n 20 "$scratch/restore-ok.log"); fail 'make restore succeeds'; exit 1; fi
check 'all services healthy after the restore' poll 90 all_healthy
snapshot >"$scratch/snapshot.b"
if cmp -s "$scratch/snapshot.a" "$scratch/snapshot.b"; then pass 'counts, contents, owners, grants, triggers and migration version match the first stack'; else last=; fail 'the restored database matches the first stack'; diff "$scratch/snapshot.a" "$scratch/snapshot.b"; fi
sed -n 's/^\(items\|users\|audit\|webauthn_credentials\|tracked_iocs\) \([0-9]*\).*/     \1 rows: \2/p' "$scratch/snapshot.b"
check 'the web role reads the restored accounts' [ "$(sql 'SET ROLE tt_web; SELECT count(*) FROM tt.users')" = 1 ]
worker_opened() { grep -q '"worker sealed values resolved","opened":1,"failed":0' <<<"$("${compose[@]}" logs --no-color worker 2>/dev/null)"; }
check 'the worker opens the sealed value with the saved key' poll 30 worker_opened
check 'https /healthz answers after the restore' curl --noproxy '*' -kfsS --max-time 5 -o /dev/null "https://127.0.0.1:$TT_PORT/healthz"

# ── No password on a command line or in output ────────────────────────────
outputs=("$argv_log" "$scratch/backup.log" "$scratch/shim.log" "$scratch/ghost.log" "$scratch/restore.log" "$scratch/restore-ok.log")
check 'the shim saw the dump and the load' grep -q 'pg_dump' "$argv_log"
check 'no secret value on a docker command line or in backup or restore output' no_secrets "${outputs[@]}"
cp "$argv_log" "$scratch/leaky.log"
cat "$site_b/secrets/db_postgres_password" >>"$scratch/leaky.log"
check 'negative: the secret check finds a password that is there' not no_secrets "$scratch/leaky.log"
