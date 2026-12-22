#!/usr/bin/env bash
# End-to-end proof for startup secret delivery (design §4.7): init, per-service
# delivery, unlock-and-delete, memory-only loading, the locked state, log
# hygiene, plus negative proofs that the checks can fail. Uses a unique project
# and scratch directories, so it cannot alter an operator's stack. No secret
# value is ever printed: every log shown on a failure goes through redact(),
# which also runs on the public CI log. Needs bash, GNU or BSD userland, Docker
# with Compose, Python 3, OpenSSL, curl and Go.

set -uo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
project="tt-sec-$(date +%s)-$$"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tt-secrets-e2e.XXXXXX") || exit 1
export BUILDX_CONFIG="$scratch/buildx"
passed=0
failed=0
compose=(docker compose -p "$project" --project-directory "$repo_root" -f "$repo_root/compose.yaml")
broken_unlock="$repo_root/scripts/.unlock-broken.sh"
observe_unlock="$repo_root/scripts/.unlock-observe.sh"
failing_unlock="$repo_root/scripts/.unlock-failing.sh"

pass() { passed=$((passed + 1)); printf 'PASS %s\n' "$1"; }
fail() { failed=$((failed + 1)); printf 'FAIL %s\n' "$1"; }
check() {
  label=$1
  shift
  if "$@"; then pass "$label"; else fail "$label"; fi
}
# expect_fail LABEL CMD...: the check is only worth anything if it can fail.
expect_fail() {
  label=$1
  shift
  if "$@"; then fail "negative: $label (check passed but should have failed)"; else pass "negative: $label"; fi
}

cleanup() {
  status=$?
  trap - EXIT
  docker rm -fv "$project-neg-1" "$project-neg-2" "$project-bind" "$project-neg-3" >/dev/null 2>&1
  docker ps -aq --filter "name=$project-probe" | xargs docker rm -fv >/dev/null 2>&1
  [ -z "${tt_pid:-}" ] || kill "$tt_pid" >/dev/null 2>&1
  [ -z "${holder:-}" ] || kill -9 "$holder" >/dev/null 2>&1
  docker volume rm -f "$project-persist" >/dev/null 2>&1
  "${compose[@]}" down -v --remove-orphans >/dev/null 2>&1
  rc=$?
  if [ "$rc" -eq 0 ]; then pass 'cleanup isolated compose project and volumes'; else fail 'cleanup isolated compose project and volumes'; fi
  rm -f "$broken_unlock" "$observe_unlock" "$failing_unlock" "$repo_root"/scripts/.unlock-*.sh "$repo_root/scripts/.fd9-lock.sh" "$repo_root/scripts/.nolockcheck.sh"
  rm -rf "$repo_root/cmd/.fifo-probe"
  rm -rf "$scratch"
  printf '%s passed, %s failed\n' "$passed" "$failed"
  if [ "$failed" -ne 0 ]; then status=1; fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mode_of() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi; }
export -f sha256
# Never print a secret: setup_token/password/secret fields and long hex or
# base64url runs are masked in every log shown on a failure (scripts/redact.sh).
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
show_log() { redact <"$1"; }
# poll SECONDS CMD...: run CMD once a second until it succeeds.
poll() {
  local n=$1
  shift
  for _ in $(seq 1 "$n"); do "$@" && return 0; sleep 1; done
  return 1
}
# The unlock lock is a kernel flock (scripts/secrets-common.sh). lock_free FILE:
# nobody holds it. hold_lock FILE: a live process takes it and keeps it until
# it dies (sets $holder).
lock_free() {
  [ -e "$1" ] || return 0
  perl -MFcntl=:flock -e 'open(my $fh, ">>", $ARGV[0]) or die; exit(flock($fh, LOCK_EX | LOCK_NB) ? 0 : 1)' "$1"
}
lock_held() { ! lock_free "$1"; }
hold_lock() {
  mkdir -p "$(dirname -- "$1")"
  perl -MFcntl=:flock -e 'open(my $fh, ">>", $ARGV[0]) or die; flock($fh, LOCK_EX) or die; sleep 600' "$1" &
  holder=$!
  poll 10 lock_held "$1"
}
# locked_now SERVICE: its health endpoint answers 503 "locked".
locked_now() {
  local args=(healthcheck) out
  [ "$1" = worker ] && args+=(--worker)
  out=$(docker exec "$(cid "$1")" /threattracker "${args[@]}" 2>&1) && return 1
  [[ $out == *' returned 503 '*': locked'* ]]
}
# answers_now SERVICE: its health endpoint answers at all (any status).
answers_now() {
  local out
  out=$(docker exec "$(cid "$1")" /threattracker healthcheck 2>&1) && return 0
  [[ $out == *' returned '* ]]
}
cid() { "${compose[@]}" ps -aq "$1" 2>/dev/null | head -n 1; }
psql_tt() { docker exec --user postgres "$(cid postgres)" psql -X -q -w -A -t -v ON_ERROR_STOP=1 -U postgres -d threattracker -c "$1" 2>/dev/null; }
health_of() { docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$(cid "$1")" 2>/dev/null; }
wait_healthy() { # service seconds
  for _ in $(seq 1 "$2"); do [ "$(health_of "$1")" = healthy ] && return 0; sleep 1; done
  return 1
}
# tar_list: read a tar stream on stdin, print "KIND MODE UID GID SIZE NAME" per
# entry (KIND d or f), the same on GNU tar and bsdtar archives.
cat >"$scratch/tarlist.py" <<'PY'
import sys, tarfile
with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as t:
    for m in t:
        print("d" if m.isdir() else "f", format(m.mode & 0o777, "o"), m.uid, m.gid, m.size, m.name.removeprefix("./"))
PY
tar_list() { python3 "$scratch/tarlist.py"; }
sorted_words() { tr ' ' '\n' | sed '/^$/d' | sort | tr '\n' ' '; }
# volume_files CONTAINER: the files in its /run/secrets, one per line. It fails
# when the container cannot be read, so an empty result always means "empty".
volume_files() {
  docker cp "$1:/run/secrets/." - >"$scratch/volume.tar" 2>/dev/null || return 1
  tar_list <"$scratch/volume.tar" >"$scratch/volume.list" 2>/dev/null || return 1
  awk '$1 == "f" && $6 != "" { print $6 }' "$scratch/volume.list"
}
# volume_count CONTAINER: how many files, only when the listing worked.
volume_count() {
  local list
  list=$(volume_files "$1") || return 1
  if [ -z "$list" ]; then echo 0; else printf '%s\n' "$list" | wc -l | tr -d ' '; fi
}

# ── Setup ─────────────────────────────────────────────────────────────────

TT_PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])') || exit 1
# A fresh clone has config/ and certs/ (from git, 0755) but no
# config/threattracker.yaml: init has to create it, and the services (uid 65532,
# not the host user) have to be able to read it. Init runs under umask 077 here
# so the result does not depend on the runner's umask.
mkdir -p "$scratch/config" "$scratch/certs"
export TT_CONFIG_DIR="$scratch/config" TT_CERTS_DIR="$scratch/certs" TT_CONFIG="$scratch/config/threattracker.yaml"
export TT_SECRETS_STORE="$scratch/secrets" TT_SECRETS_STAGE="$scratch/run-secrets"
export TT_BIND_ADDR=127.0.0.1 TT_PORT
export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE="$repo_root/compose.yaml"
# shellcheck source=secrets-common.sh
. "$repo_root/scripts/secrets-common.sh" # tar_owner, the push helper unlock.sh uses
secret_names=(db_postgres_password db_tt_migrate_password db_tt_web_password db_tt_worker_password)

# ── init and what it leaves on disk (f) ───────────────────────────────────

check 'fresh clone: there is no config/threattracker.yaml before init' [ ! -e "$TT_CONFIG" ]
if (umask 077 && env TT_SECRETS_PROVIDER=file "$repo_root/scripts/init.sh" >"$scratch/init1.log" 2>&1); then pass 'make init (file provider) succeeds'; else fail 'make init (file provider) succeeds'; show_log "$scratch/init1.log"; exit 1; fi
check 'init created config/threattracker.yaml with mode 0644 even under umask 077' [ "$(mode_of "$TT_CONFIG")" = 644 ]
config_dir_private_write() { [ $(( 0$(mode_of "$TT_CONFIG_DIR") & 022 )) -eq 0 ]; }
check 'the config directory is not group or world writable' config_dir_private_write
# The services run as uid 65532 and read the config through a bind mount; this
# is a real read as that uid (it only proves something on a native Linux daemon,
# where bind mounts keep the host owner; Docker Desktop and OrbStack map it).
config_readable_by_service() {
  docker run --rm --user 65532:65532 --read-only --cap-drop ALL --entrypoint sh -v "$TT_CONFIG_DIR:/config:ro" threattracker-postgres:local -c 'head -c 1 /config/threattracker.yaml >/dev/null'
}
# A port that is free now; written into the created config like a hand edit.
sed "s/^  port: 8443.*/  port: $TT_PORT/" "$TT_CONFIG" >"$scratch/config.new" && cat "$scratch/config.new" >"$TT_CONFIG"
check 'init created ./secrets with mode 0700' [ "$(mode_of "$scratch/secrets")" = 700 ]
files_ok=1
for name in "${secret_names[@]}"; do [ "$(mode_of "$scratch/secrets/$name")" = 600 ] && [ -s "$scratch/secrets/$name" ] || files_ok=0; done
check 'every startup secret file exists, is non-empty and has mode 0600' [ "$files_ok" -eq 1 ]
check 'init wrote secrets.provider: file to the config' grep -Eq '^  provider: file' "$TT_CONFIG"
check 'config keeps its other settings' grep -q "port: $TT_PORT" "$TT_CONFIG"
git_ignored=1
for p in secrets/db_postgres_password run/secrets/web/db_tt_web_password; do git -C "$repo_root" check-ignore -q "$p" || git_ignored=0; done
check './secrets and ./run/secrets are git-ignored' [ "$git_ignored" -eq 1 ]
sums_before=$(cat "$scratch"/secrets/* | sha256)
env TT_SECRETS_PROVIDER=file "$repo_root/scripts/init.sh" >"$scratch/init2.log" 2>&1
sums_after=$(cat "$scratch"/secrets/* | sha256)
if [ "$sums_before" = "$sums_after" ] && grep -q '0 created, 4 kept' "$scratch/init2.log"; then pass 'a second init keeps the existing secrets'; else fail 'a second init keeps the existing secrets'; fi

# Adopting an old ./run/secrets: its values must survive, since a Postgres
# volume initialised with them would reject new ones.
mkdir -p "$scratch/adopt/stage"
for name in "${secret_names[@]}"; do openssl rand -hex 24 >"$scratch/adopt/stage/$name"; done
old_sums=$(cat "$scratch"/adopt/stage/* | sha256)
cp "$repo_root/config/threattracker.example.yaml" "$scratch/adopt/config.yaml"
env TT_SECRETS_PROVIDER=file TT_SECRETS_STORE="$scratch/adopt/store" TT_SECRETS_STAGE="$scratch/adopt/stage" TT_CONFIG="$scratch/adopt/config.yaml" \
  "$repo_root/scripts/init.sh" >"$scratch/init3.log" 2>&1
if [ "$(cat "$scratch"/adopt/store/db_* | sha256)" = "$old_sums" ] && [ ! -e "$scratch/adopt/stage" ] && grep -q '0 created, 0 kept, 4 adopted' "$scratch/init3.log"; then
  pass 'init adopts an existing ./run/secrets instead of generating new passwords'; else fail 'init adopts an existing ./run/secrets instead of generating new passwords'; fi
other_provider_rc=0
env TT_SECRETS_PROVIDER=onepassword "$repo_root/scripts/init.sh" >/dev/null 2>"$scratch/init4.log" || other_provider_rc=$?
if [ "$other_provider_rc" -eq 2 ] && grep -q 'not implemented yet (card 3/6)' "$scratch/init4.log"; then pass 'other providers exit 2 with "not implemented yet"'; else fail 'other providers exit 2 with "not implemented yet"'; fi

# A file:// reference the worker must load, and one it must refuse.
openssl rand -hex 16 >"$scratch/secrets/probe_secret"
chmod 0600 "$scratch/secrets/probe_secret"
cd "$repo_root" || exit 1
if go run ./cmd/threattracker config set integrations.x.bearer_token file:///run/secrets/probe_secret >/dev/null &&
  go run ./cmd/threattracker config set integrations.bluesky.app_password file:///etc/passwd >/dev/null; then pass 'config references one valid and one out-of-bounds file:// secret'; else fail 'config references one valid and one out-of-bounds file:// secret'; exit 1; fi
secret_values=()
for name in "${secret_names[@]}" probe_secret; do secret_values+=("$(tr -d '\n' <"$scratch/secrets/$name")"); done
leaked_in_config=0
for v in "${secret_values[@]}"; do grep -qF -- "$v" "$TT_CONFIG" && leaked_in_config=1; done
check 'config holds no plain secret value' [ "$leaked_in_config" -eq 0 ]

# Variants of unlock.sh made from the real one, so they cannot drift from it:
#   observe: freezes each service's container around its delivery and records
#            the files that really arrived (tar listing of the volume), because
#            a service deletes its files as soon as it has loaded them;
#   failing: delivers to web with the container frozen, then fails, to show that
#            the cleanup scrubs a container that never loaded its files.
mkdir -p "$scratch/observed"
python3 - "$repo_root/scripts/unlock.sh" "$observe_unlock" "$failing_unlock" <<'PY'
import sys
src, observe, failing = sys.argv[1:]
text = open(src).read()
pre = '  (cd "$run_dir/$service" && tar_owner "$uid" "${files[@]}") |\n'
post = "  printf 'unlock: delivered to %s: %s\\n' \"$service\" \"${files[*]}\"\n"
assert pre in text and post in text
pause = '  docker pause "$(container_of "$service")" >/dev/null\n'
observed = ('  docker cp "$(container_of "$service"):/run/secrets/." - | python3 "$TT_TARLIST" >>"$TT_OBSERVE_DIR/$service"\n'
            '  docker unpause "$(container_of "$service")" >/dev/null\n')
open(observe, "w").write(text.replace(pre, pause + pre).replace(post, post + observed))
fail_pre = '  if [ "$service" = web ]; then docker pause "$(container_of web)" >/dev/null; fi\n'
fail_post = '  if [ "$service" = web ]; then exit 1; fi\n'
open(failing, "w").write(text.replace(pre, fail_pre + pre).replace(post, post + fail_post))
PY
chmod +x "$observe_unlock" "$failing_unlock"
export TT_OBSERVE_DIR="$scratch/observed" TT_TARLIST="$scratch/tarlist.py"

# ── Config references to another service's secret (M1) ───────────────────

cp "$TT_CONFIG" "$scratch/config-reserved.yaml"
reserved_rc=0
go run ./cmd/threattracker config set integrations.x.bearer_token file:///run/secrets/db_postgres_password --file "$scratch/config-reserved.yaml" >"$scratch/reserved-set.log" 2>&1 || reserved_rc=$?
check 'config set refuses a file:// reference to the postgres superuser password' bash -c "[ '$reserved_rc' -ne 0 ] && grep -q 'belongs to another service' '$scratch/reserved-set.log'"
# A hand edit that bypasses the validating writer: the reference sits in the file.
cp "$TT_CONFIG" "$scratch/config-reserved.yaml"
sed -i.bak 's|file:///run/secrets/probe_secret|file:///run/secrets/db_tt_web_password|' "$scratch/config-reserved.yaml"
rm -f "$scratch/config-reserved.yaml.bak"
validate_rc=0
go run ./cmd/threattracker config validate --file "$scratch/config-reserved.yaml" >"$scratch/reserved-validate.log" 2>&1 || validate_rc=$?
check 'config validate fails on a worker reference to the web password' bash -c "[ '$validate_rc' -ne 0 ] && grep -q 'belongs to another service' '$scratch/reserved-validate.log'"
unlock_reserved_rc=0
TT_CONFIG="$scratch/config-reserved.yaml" ./scripts/unlock.sh >"$scratch/unlock-reserved.log" 2>&1 || unlock_reserved_rc=$?
check 'unlock refuses a reserved file for the worker before staging anything' bash -c "[ '$unlock_reserved_rc' -ne 0 ] && grep -q 'belongs to another service' '$scratch/unlock-reserved.log' && [ ! -e '$TT_SECRETS_STAGE' ]"
sed 's|db_tt_web_password|db_tt_worker_password|' "$scratch/config-reserved.yaml" >"$scratch/config-own.yaml"
check 'a worker reference to its own password is allowed' go run ./cmd/threattracker config validate --file "$scratch/config-own.yaml"

# ── Legacy ./run/secrets is never deleted before it is adopted (M3) ───────

legacy="$scratch/legacy"
mkdir -p "$legacy/stage" "$legacy/store"
for name in "${secret_names[@]}"; do openssl rand -hex 24 >"$legacy/stage/$name"; done
cp -R "$legacy/stage" "$legacy/stage-orig"
legacy_sums=$(cat "$legacy"/stage/* | sha256)
legacy_intact() { [ "$(cat "$legacy"/stage/* 2>/dev/null | sha256)" = "$legacy_sums" ]; }
legacy_env=(TT_SECRETS_STORE="$legacy/store" TT_SECRETS_STAGE="$legacy/stage")
cp "$TT_CONFIG" "$legacy/config-op.yaml"
go run ./cmd/threattracker config set secrets.provider onepassword --file "$legacy/config-op.yaml" >/dev/null
rc=0
env "${legacy_env[@]}" TT_CONFIG="$legacy/config-op.yaml" ./scripts/unlock.sh >/dev/null 2>&1 || rc=$?
check 'unlock with a provider that is not ready exits 2 and leaves the old ./run/secrets alone' bash -c "[ '$rc' -eq 2 ]"
check '... and the old ./run/secrets files are unchanged' legacy_intact
rc=0
mkdir -p "$legacy/nodocker"
for tool in bash env dirname cat mkdir sed awk grep sort head basename date rm cmp perl; do ln -sf "$(command -v "$tool")" "$legacy/nodocker/$tool"; done
env "${legacy_env[@]}" PATH="$legacy/nodocker" "$BASH" ./scripts/unlock.sh >"$scratch/legacy-nodocker.log" 2>&1 || rc=$?
check 'unlock that fails before any work (no docker) exits non-zero' bash -c "[ '$rc' -ne 0 ] && grep -q 'docker is not on PATH' '$scratch/legacy-nodocker.log'"
check '... and the old ./run/secrets files are unchanged (no cleanup ran over them)' legacy_intact
echo different >"$legacy/store/db_tt_web_password"
chmod 0600 "$legacy/store/db_tt_web_password"
rc=0
env "${legacy_env[@]}" ./scripts/unlock.sh >"$scratch/legacy-conflict.log" 2>&1 || rc=$?
check 'unlock refuses when a store file differs from the old ./run/secrets' bash -c "[ '$rc' -ne 0 ] && grep -q 'Nothing was deleted' '$scratch/legacy-conflict.log'"
check '... and the old web password is still there' bash -c "[ -s '$legacy/stage/db_tt_web_password' ]"
rm -f "$legacy/store/db_tt_web_password"
rc=0
env "${legacy_env[@]}" TT_CONFIG="$scratch/config-reserved.yaml" ./scripts/unlock.sh >"$scratch/legacy-adopt.log" 2>&1 || rc=$?
adopted_ok=1
for name in "${secret_names[@]}"; do [ -s "$legacy/store/$name" ] || adopted_ok=0; done
check 'unlock adopts the old ./run/secrets into ./secrets, then fails on the reserved reference' bash -c "[ '$rc' -ne 0 ] && grep -q 'adopted 1 password' '$scratch/legacy-adopt.log' && [ '$adopted_ok' -eq 1 ]"
check '... the adopted values are exactly the old ones' bash -c "[ \"\$(for n in ${secret_names[*]}; do cat '$legacy'/store/\$n; done | sha256)\" = \"\$(for n in ${secret_names[*]}; do cat '$legacy'/stage-orig/\$n; done | sha256)\" ]"

# ── Store files that alias another service's secret (M1) ──────────────────

# Stage-only variants of the real unlock.sh: everything up to the point where
# it starts containers, so staging can be inspected without a stack. The
# unguarded one has the symlink/regular-file guard removed.
stageonly_unlock="$repo_root/scripts/.unlock-stageonly.sh"
unguarded_unlock="$repo_root/scripts/.unlock-unguarded.sh"
python3 - "$repo_root/scripts/unlock.sh" "$stageonly_unlock" "$unguarded_unlock" <<'PY'
import sys
src, guarded, unguarded = sys.argv[1:]
text = open(src).read()
cut = text.index('# ── 2. Start and push')
head = text[:cut] + 'release_lock\nprintf "staged\\n"\n'
guard = 'if [ -L "$src" ] || { [ -e "$src" ] && [ ! -f "$src" ]; }; then'
assert guard in head
open(guarded, "w").write(head)
open(unguarded, "w").write(head.replace(guard, 'if false; then'))
PY
chmod +x "$stageonly_unlock" "$unguarded_unlock"
m1="$scratch/m1"
mkdir -p "$m1/store-link" "$m1/store-fifo"
for d in store-link store-fifo; do
  cp "$scratch"/secrets/* "$m1/$d/"
  chmod 0700 "$m1/$d"
done
rm -f "$m1/store-link/db_tt_worker_password"
ln -s db_postgres_password "$m1/store-link/db_tt_worker_password"
rm -f "$m1/store-fifo/db_tt_web_password"
mkfifo "$m1/store-fifo/db_tt_web_password"
m1_run() { # script storedir stagedir logfile (bounded: a hang counts as a failure)
  env TT_SECRETS_STORE="$2" TT_SECRETS_STAGE="$3" "$1" >"$4" 2>&1 &
  local pid=$! n
  for n in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || { wait "$pid"; return $?; }; sleep 1; done
  kill "$pid" 2>/dev/null
  wait "$pid" 2>/dev/null
  return 99
}
rc=0
m1_run "$stageonly_unlock" "$m1/store-link" "$m1/stage-link" "$m1/link.log" || rc=$?
check 'a store file that is a symlink (worker password -> superuser password) is refused, naming the file' bash -c "[ '$rc' -eq 1 ] && grep -q 'db_tt_worker_password in .* is a symlink or not a regular file' '$m1/link.log'"
check '... and nothing is left staged' bash -c "[ ! -e '$m1/stage-link' ]"
rc=0
m1_run "$unguarded_unlock" "$m1/store-link" "$m1/stage-link-open" "$m1/link-open.log" || rc=$?
alias_leaks() { cmp -s "$m1"/stage-link-open/.run.*/worker/db_tt_worker_password "$scratch/secrets/db_postgres_password"; }
check 'negative: without the guard the symlink really stages the superuser password as the worker file' bash -c "[ '$rc' -eq 0 ]"
check '... (proof: the staged worker file is byte-identical to the superuser password)' alias_leaks
rm -rf "$m1/stage-link-open"
rc=0
m1_run "$stageonly_unlock" "$m1/store-fifo" "$m1/stage-fifo" "$m1/fifo.log" || rc=$?
check 'a FIFO in the store is refused promptly (no hang) and nothing is staged' bash -c "[ '$rc' -eq 1 ] && grep -q 'is a symlink or not a regular file' '$m1/fifo.log' && [ ! -e '$m1/stage-fifo' ]"
# Case aliases: macOS file systems are case-insensitive.
sed 's|file:///run/secrets/probe_secret|file:///run/secrets/DB_POSTGRES_PASSWORD|' "$TT_CONFIG" >"$m1/config-upper.yaml"
rc=0
go run ./cmd/threattracker config validate --file "$m1/config-upper.yaml" >"$m1/upper-validate.log" 2>&1 || rc=$?
check 'config validate refuses an UPPERCASE alias of the superuser password' bash -c "[ '$rc' -ne 0 ] && grep -q 'belongs to another service' '$m1/upper-validate.log'"
rc=0
TT_CONFIG="$m1/config-upper.yaml" TT_SECRETS_STAGE="$m1/stage-upper" ./scripts/unlock.sh >"$m1/upper-unlock.log" 2>&1 || rc=$?
check 'unlock refuses the UPPERCASE alias too, and stages nothing' bash -c "[ '$rc' -ne 0 ] && grep -q 'belongs to another service' '$m1/upper-unlock.log' && [ ! -e '$m1/stage-upper' ]"
sed 's|file:///run/secrets/probe_secret|file:///run/secrets/db_tt_worker_password|' "$TT_CONFIG" >"$m1/config-own-case.yaml"
check 'control: a reference to the worker'"'"'s OWN password in its canonical spelling is still allowed' go run ./cmd/threattracker config validate --file "$m1/config-own-case.yaml"
sed 's|file:///run/secrets/probe_secret|file:///run/secrets/Db_Tt_Worker_Password|' "$TT_CONFIG" >"$m1/config-own-mixed.yaml"
rc=0
go run ./cmd/threattracker config validate --file "$m1/config-own-mixed.yaml" >"$m1/own-mixed.log" 2>&1 || rc=$?
check 'a mixed-case spelling of the worker'"'"'s own password is refused (it would overwrite the staged lower-case file)' bash -c "[ '$rc' -ne 0 ] && grep -q 'case-insensitive' '$m1/own-mixed.log'"
rm -f "$stageonly_unlock" "$unguarded_unlock"

# ── The secret reader never blocks on a FIFO (M4) ─────────────────────────

# A throwaway program inside the module, so it can import internal/secrets.
fifo_probe_dir="$repo_root/cmd/.fifo-probe"
mkdir -p "$fifo_probe_dir"
cat >"$fifo_probe_dir/main.go" <<'GO'
package main

import (
	"fmt"
	"os"

	"github.com/theomegabit/threat-tracker/internal/secrets"
)

func main() {
	if _, err := secrets.Read(os.Args[1]); err != nil {
		fmt.Println("refused:", err)
		os.Exit(1)
	}
	fmt.Println("read ok")
}
GO
if go build -o "$scratch/fifoprobe" ./cmd/.fifo-probe; then pass 'build the secret-reader probe'; else fail 'build the secret-reader probe'; fi
rm -rf "$fifo_probe_dir"
mkfifo "$scratch/reader-fifo"
printf 'pw\n' >"$scratch/reader-regular"
chmod 0600 "$scratch/reader-regular"
bounded() { # seconds out cmd...: run cmd, kill after seconds; returns 99 on a hang
  local secs=$1 out=$2 pid n
  shift 2
  "$@" >"$out" 2>&1 &
  pid=$!
  for n in $(seq 1 "$secs"); do kill -0 "$pid" 2>/dev/null || { wait "$pid"; return $?; }; sleep 1; done
  kill "$pid" 2>/dev/null
  wait "$pid" 2>/dev/null
  return 99
}
rc=0
bounded 10 "$scratch/fifo-read.out" "$scratch/fifoprobe" "$scratch/reader-fifo" || rc=$?
check 'the secret reader refuses a FIFO within 10 seconds' bash -c "[ '$rc' -eq 1 ] && grep -q 'is not a regular file' '$scratch/fifo-read.out'"
rc=0
bounded 10 "$scratch/regular-read.out" "$scratch/fifoprobe" "$scratch/reader-regular" || rc=$?
check 'control: the same reader reads a regular 0600 file' bash -c "[ '$rc' -eq 0 ]"
# Negative: opening a FIFO the ordinary way does block, so the bound above means something.
rc=0
bounded 2 "$scratch/fifo-cat.out" cat "$scratch/reader-fifo" || rc=$?
check 'negative: a plain open of that FIFO hangs (cat is still blocked after 2 seconds)' bash -c "[ '$rc' -eq 99 ]"

# ── Contenders enter one at a time, and a dead holder frees the lock (M2) ──

cat >"$scratch/lockrace.sh" <<'SH'
#!/usr/bin/env bash
# lockrace.sh REPO LOCKFILE INSIDE OUT MODE BARRIER: take the lock the way
# unlock.sh does (MODE locked) or not at all (MODE bare), hold it briefly, and
# record whether another holder was inside at the same time. Every contender
# first reports ready (BARRIER/ready.PID) and waits for BARRIER/go, so all of
# them race at the same moment however slowly each one started.
set -uo pipefail
repo=$1 lock_file=$2 inside=$3 out=$4 mode=$5 barrier=$6
. "$repo/scripts/secrets-common.sh"
lock_timeout=120
holds_lock=0
: >"$barrier/ready.$$"
for _ in $(seq 1 600); do [ -e "$barrier/go" ] && break; sleep 0.05; done
if [ "$mode" = locked ]; then acquire_lock 2>/dev/null; fi
mkdir "$inside" 2>/dev/null || echo 'VIOLATION two holders at once' >>"$out"
sleep 0.3
echo entered >>"$out"
rmdir "$inside" 2>/dev/null
if [ "$mode" = locked ]; then release_lock; fi
SH
chmod +x "$scratch/lockrace.sh"
race_dir="$scratch/race"
mkdir -p "$race_dir"
race_round() { # mode contenders: all released together through a barrier
  local mode=$1 n=$2 pids=() out="$race_dir/out" barrier="$race_dir/barrier" ready
  rm -rf "$race_dir/inside" "$out" "$barrier"
  mkdir -p "$barrier"
  : >"$out"
  for _ in $(seq 1 "$n"); do
    "$scratch/lockrace.sh" "$repo_root" "$race_dir/lock" "$race_dir/inside" "$out" "$mode" "$barrier" &
    pids+=($!)
  done
  for _ in $(seq 1 600); do
    ready=$(find "$barrier" -name 'ready.*' | wc -l)
    [ "$ready" -ge "$n" ] && break
    sleep 0.05
  done
  : >"$barrier/go"
  wait "${pids[@]}"
}
race_clean() { # contenders
  ! grep -q VIOLATION "$race_dir/out" && [ "$(grep -c '^entered$' "$race_dir/out")" -eq "$1" ]
}
race_all_clean() {
  local _
  for _ in 1 2 3 4 5; do
    race_round locked 4 || return 1
    race_clean 4 || return 1
  done
}
check 'five rounds of four contenders racing for the lock: each enters once, never two at the same time' race_all_clean
race_unlocked_overlaps() { race_round bare 4 && race_clean 4; }
expect_fail 'without the lock the same four contenders overlap' race_unlocked_overlaps
rm -rf "$race_dir"

# A holder killed with SIGKILL frees the lock at once: nothing to reap, no timeout.
cat >"$scratch/lockholder.sh" <<'SH'
#!/usr/bin/env bash
# lockholder.sh REPO LOCKFILE READY: take the lock like unlock.sh and sit on it.
set -uo pipefail
repo=$1 lock_file=$2 ready=$3
. "$repo/scripts/secrets-common.sh"
lock_timeout=10
holds_lock=0
acquire_lock
: >"$ready"
while :; do sleep 1; done
SH
chmod +x "$scratch/lockholder.sh"
kill9_dir="$scratch/kill9"
mkdir -p "$kill9_dir"
"$scratch/lockholder.sh" "$repo_root" "$kill9_dir/lock" "$kill9_dir/ready" &
holder=$!
poll 10 test -e "$kill9_dir/ready"
check 'a holder that took the lock really holds it' lock_held "$kill9_dir/lock"
kill -9 "$holder"
wait "$holder" 2>/dev/null
kill9_acquire() {
  bash -c '. "$1/scripts/secrets-common.sh"; lock_file=$2 lock_timeout=0 holds_lock=0; acquire_lock; [ "$holds_lock" -eq 1 ]' _ "$repo_root" "$kill9_dir/lock"
}
kill9_start=$SECONDS
check 'after kill -9 of the holder the next contender acquires immediately (timeout 0, no reaping)' kill9_acquire
check '... in under two seconds' [ $((SECONDS - kill9_start)) -lt 2 ]
holder=
rm -rf "$kill9_dir"

# SIGKILL of the real unlock while one of its children (a docker call that hangs)
# is still alive: the child must not keep the lock. The docker stub sleeps.
kc="$scratch/killchild"
mkdir -p "$kc/bin"
cat >"$kc/bin/docker" <<'SH'
#!/bin/sh
echo $$ >>"$KC_LOG"
exec sleep 600
SH
chmod +x "$kc/bin/docker"
# shellcheck disable=SC2016 # the patterns are literal text of the scripts
# The negative control: the previous lock, held on fd 9 by the shell itself, which
# every child and forked subshell inherits.
cat >"$repo_root/scripts/.fd9-lock.sh" <<'SH'
try_flock() {
  perl -MFcntl=:flock -e 'open(my $fh, ">&=", 9) or die; exit(flock($fh, LOCK_EX | LOCK_NB) ? 0 : 1)' 2>/dev/null
}
acquire_lock() {
  local deadline=$((SECONDS + lock_timeout)) told=0
  mkdir -p "$(dirname -- "$lock_file")"
  : >>"$lock_file"
  exec 9>>"$lock_file"
  until try_flock; do
    [ "$told" -eq 1 ] || { printf 'unlock: another unlock is running; waiting for it\n' >&2; told=1; }
    [ "$SECONDS" -lt "$deadline" ] || { printf 'unlock: gave up waiting\n' >&2; exit 1; }
    sleep 1
  done
  holds_lock=1
}
release_lock() { exec 9>&-; holds_lock=0; }
lock_valid() { [ "$holds_lock" -eq 1 ]; }
require_lock() { :; }
SH
awk '{print} /^\. .*secrets-common\.sh"$/ {print ". \"$(dirname -- \"${BASH_SOURCE[0]}\")/.fd9-lock.sh\""}' "$repo_root/scripts/unlock.sh" >"$repo_root/scripts/.unlock-nofix.sh"
chmod +x "$repo_root/scripts/.unlock-nofix.sh"
kc_env=(KC_LOG="$kc/calls" TT_SECRETS_STAGE="$kc/stage" PATH="$kc/bin:$PATH")
# shellcheck disable=SC2329 # called by poll
second_call() { [ "$(wc -l <"$kc/calls")" -ge 2 ]; }
# kill_child_run SCRIPT: kill -9 an unlock stuck in the docker stub, then see
# whether the lock is free and whether the next unlock gets past the lock.
kill_child_run() {
  local script=$1 pid next
  : >"$kc/calls"
  env "${kc_env[@]}" TT_UNLOCK_TIMEOUT=3 "$script" >"$kc/first.log" 2>&1 &
  pid=$!
  poll 20 test -s "$kc/calls" || { echo "docker stub never called: $(head -c 300 "$kc/first.log")" >&2; return 1; }
  kill -9 "$pid"
  wait "$pid" 2>/dev/null
  poll 2 lock_free "$kc/.unlock.lock" || { echo "lock still held after kill -9" >&2; return 1; }
  env "${kc_env[@]}" TT_UNLOCK_TIMEOUT=3 "$script" >"$kc/next.log" 2>&1 &
  next=$!
  local reached=0
  poll 10 second_call || reached=1
  kill -9 "$next" 2>/dev/null
  wait "$next" 2>/dev/null
  if [ "$reached" -ne 0 ] || grep -q 'waiting for it' "$kc/next.log"; then
    echo "next unlock did not enter: $(head -c 300 "$kc/next.log")" >&2
    return 1
  fi
}
check 'kill -9 of a real unlock stuck in a docker call: the child does not hold the lock and the next unlock enters at once' kill_child_run "$repo_root/scripts/unlock.sh"
kill_children() { [ -s "$kc/calls" ] && xargs kill -9 <"$kc/calls" 2>/dev/null; true; }
kill_children
rm -rf "$kc/stage" "$kc/.unlock.lock"
expect_fail 'the same test fails against an unlock that holds the lock on a descriptor its children inherit' kill_child_run "$repo_root/scripts/.unlock-nofix.sh"
kill_children
rm -rf "$repo_root/scripts/.unlock-nofix.sh" "$repo_root/scripts/.fd9-lock.sh" "$repo_root/scripts/.nolockcheck.sh"

# The helper that holds the lock is killed, not the unlock: the lock is gone while
# the unlock lives on. A second unlock then takes the lock and stages. The first
# one, when its blocked docker call ends, must stop with an error and leave the
# second one's staging and lock alone. (Here run_dir is the per-run staging
# directory and the token check; the negative variant removes both.)
cat >"$repo_root/scripts/.nolockcheck.sh" <<'SH'
lock_valid() { [ "$holds_lock" -eq 1 ]; }
require_lock() { :; }
SH
# shellcheck disable=SC2016 # literal text of the script
awk '{print} /^\. .*secrets-common\.sh"$/ {print ". \"$(dirname -- \"${BASH_SOURCE[0]}\")/.nolockcheck.sh\""}' "$repo_root/scripts/unlock.sh" |
  sed 's|^run_dir=\$(claim_run_dir).*$|run_dir=$stage_dir|' >"$repo_root/scripts/.unlock-nohelpercheck.sh"
chmod +x "$repo_root/scripts/.unlock-nohelpercheck.sh"
# shellcheck disable=SC2016 # literal text of the script
grep -q '^run_dir=\$stage_dir$' "$repo_root/scripts/.unlock-nohelpercheck.sh" || fail 'helper-death negative variant was not built'
# files_except DIR: checksums of every staged file not under DIR (A's own directory is allowed to go)
files_except() { find "$kc/stage" -type f -not -path "$1/*" -exec cksum {} + 2>/dev/null | sed "s|$kc/stage/||" | sort; }
# helper_death_run SCRIPT: A blocks in the docker stub holding the lock; A's helper
# is SIGKILLed; B takes the lock and stages; A's stub call ends. Succeeds when A
# stops non-zero saying the lock was lost, B's staging is byte-for-byte what it
# was and B still holds the lock, and B then ends and removes its own staging.
helper_death_run() {
  local script=$1 a b a_dir before after arc=0
  rm -rf "$kc/stage" "$kc/.unlock.lock"
  : >"$kc/calls"
  env "${kc_env[@]}" TT_UNLOCK_TIMEOUT=5 "$script" >"$kc/a.log" 2>&1 &
  a=$!
  poll 20 test -s "$kc/calls" || { echo "A never reached docker: $(head -c 300 "$kc/a.log")" >&2; kill -9 "$a"; return 1; }
  a_dir=$(echo "$kc"/stage/.run.*)
  [ -d "$a_dir" ] || a_dir=$kc/stage-none
  pkill -9 -f "^perl .*$kc/.unlock.lock"
  poll 5 lock_free "$kc/.unlock.lock" || { echo "lock still held after the helper was killed" >&2; kill -9 "$a"; return 1; }
  env "${kc_env[@]}" TT_UNLOCK_TIMEOUT=5 "$script" >"$kc/b.log" 2>&1 &
  b=$!
  poll 20 second_call || { echo "B never reached docker: $(head -c 300 "$kc/b.log")" >&2; kill -9 "$a" "$b"; return 1; }
  before=$(files_except "$a_dir")
  [ -n "$before" ] || { echo "B staged nothing" >&2; kill -9 "$a" "$b"; return 1; }
  kill -9 "$(sed -n 1p "$kc/calls")"
  wait "$a" 2>/dev/null || arc=$?
  after=$(files_except "$a_dir")
  if [ "$before" != "$after" ]; then
    echo "A's cleanup changed B's staging" >&2
    kill -9 "$b"; return 1
  fi
  if [ "$arc" -eq 0 ] || ! grep -q 'lost the lock' "$kc/a.log"; then
    echo "A did not stop with the lost-lock error (rc $arc): $(head -c 300 "$kc/a.log")" >&2
    kill -9 "$b"; return 1
  fi
  if ! kill -0 "$b" 2>/dev/null || ! lock_held "$kc/.unlock.lock"; then
    echo "B or its lock is gone" >&2; kill -9 "$b" 2>/dev/null; return 1
  fi
  kill -9 "$(sed -n 2p "$kc/calls")"
  wait "$b" 2>/dev/null || true
  poll 5 lock_free "$kc/.unlock.lock" || { echo "lock held after B ended" >&2; return 1; }
  [ -z "$(find "$kc/stage" -mindepth 1 2>/dev/null)" ] || { echo "B left staging behind" >&2; return 1; }
}
check 'SIGKILL of the lock helper of a running unlock: a second unlock takes the lock, and the first stops with an error without touching the second one'"'"'s staging' helper_death_run "$repo_root/scripts/unlock.sh"
kill_children
rm -rf "$kc/stage" "$kc/.unlock.lock"
expect_fail 'the same test fails against an unlock without the per-run staging and the lock check' helper_death_run "$repo_root/scripts/.unlock-nohelpercheck.sh"
kill_children

# ── Cleanup only ever removes its own directory (round 8) ─────────────────
# A passes its lock check in cleanup and is held up just before its first rm; A's
# helper is SIGKILLed; B takes the lock and stages; A resumes. A may remove its
# own directory and nothing of B's. The rm stub pauses only the run that has
# PAUSE_RM set, and only once the test arms it.
cat >"$kc/bin/rm" <<'SH'
#!/bin/sh
if [ -n "${PAUSE_RM:-}" ] && [ -e "$PAUSE_RM.arm" ]; then
  : >"$PAUSE_RM.hit"
  while [ ! -e "$PAUSE_RM.go" ]; do sleep 0.1; done
fi
exec /bin/rm "$@"
SH
chmod +x "$kc/bin/rm"
# The previous cleanup: after the lock check it removed EVERY .run.* directory.
# shellcheck disable=SC2016 # literal text of the script
awk '/^acquire_lock$/ {
  print "clear_own_stage() { local d; rm -rf \"${stage_dir:?}/web\"; for d in \"$stage_dir\"/.run.*; do [ -d \"$d\" ] && [ ! -L \"$d\" ] && rm -rf \"$d\"; done; run_dir=; rmdir \"$stage_dir\" 2>/dev/null || true; }"
} {print}' "$repo_root/scripts/unlock.sh" >"$repo_root/scripts/.unlock-sweepall.sh"
chmod +x "$repo_root/scripts/.unlock-sweepall.sh"
grep -q '^clear_own_stage() { local d; rm -rf .*for d' "$repo_root/scripts/.unlock-sweepall.sh" || fail 'sweep-all negative variant was not built'
interleave_run() {
  local script=$1 a b a_dir before after pf="$kc/pause"
  rm -rf "$kc/stage" "$kc/.unlock.lock" "$pf".arm "$pf".hit "$pf".go
  : >"$kc/calls"
  PAUSE_RM="$pf" env "${kc_env[@]}" TT_UNLOCK_TIMEOUT=5 "$script" >"$kc/a.log" 2>&1 &
  a=$!
  poll 20 test -s "$kc/calls" || { echo "A never reached docker: $(head -c 300 "$kc/a.log")" >&2; kill -9 "$a"; return 1; }
  a_dir=$(echo "$kc"/stage/.run.*)
  : >"$pf.arm"
  kill -9 "$(sed -n 1p "$kc/calls")" # A's docker call fails: A starts its cleanup
  poll 20 test -e "$pf.hit" || { echo "A never reached its first rm: $(head -c 300 "$kc/a.log")" >&2; : >"$pf.go"; kill -9 "$a"; return 1; }
  pkill -9 -f "^perl .*$kc/.unlock.lock"
  poll 5 lock_free "$kc/.unlock.lock" || { echo "lock still held after the helper was killed" >&2; : >"$pf.go"; kill -9 "$a"; return 1; }
  env "${kc_env[@]}" TT_UNLOCK_TIMEOUT=5 "$script" >"$kc/b.log" 2>&1 &
  b=$!
  poll 20 second_call || { echo "B never reached docker: $(head -c 300 "$kc/b.log")" >&2; : >"$pf.go"; kill -9 "$a" "$b"; return 1; }
  [ -d "$a_dir" ] || { echo "B's start removed A's live directory" >&2; : >"$pf.go"; kill -9 "$a" "$b"; return 1; }
  before=$(files_except "$a_dir")
  [ -n "$before" ] || { echo "B staged nothing" >&2; : >"$pf.go"; kill -9 "$a" "$b"; return 1; }
  : >"$pf.go"
  wait "$a" 2>/dev/null
  after=$(files_except "$a_dir")
  if [ "$before" != "$after" ]; then
    echo "A's cleanup removed or changed B's staging" >&2
    kill -9 "$b"; return 1
  fi
  [ ! -e "$a_dir" ] || { echo "A did not remove its own directory" >&2; kill -9 "$b"; return 1; }
  if ! kill -0 "$b" 2>/dev/null || ! lock_held "$kc/.unlock.lock"; then
    echo "B or its lock is gone" >&2; kill -9 "$b" 2>/dev/null; return 1
  fi
  kill -9 "$(sed -n 2p "$kc/calls")"
  wait "$b" 2>/dev/null || true
  poll 5 lock_free "$kc/.unlock.lock" || { echo "lock held after B ended" >&2; return 1; }
  [ -z "$(find "$kc/stage" -mindepth 1 2>/dev/null)" ] || { echo "B left staging behind" >&2; return 1; }
}
check 'A passes its lock check and pauses, its helper is SIGKILLed, B stages, A resumes: A removes only its own directory, B'"'"'s staging is untouched' interleave_run "$repo_root/scripts/unlock.sh"
kill_children
expect_fail 'the same interleaving fails against a cleanup that removes every .run.* directory after its lock check' interleave_run "$repo_root/scripts/.unlock-sweepall.sh"
kill_children
# the paused A of the negative run may still be waiting for its go file
: >"$kc/pause.go"
sleep 0.3
rm -f "$repo_root/scripts/.unlock-sweepall.sh"

# sweep_stale: a crashed run's directory goes, a live run's stays even when the
# main lock was lost, whatever else is in the directory.
sweep_run() { # sweeper: real | naive
  local sweeper=$1 a a_dir out
  rm -rf "$kc/stage" "$kc/.unlock.lock" "$kc/pause."*
  : >"$kc/calls"
  env "${kc_env[@]}" TT_UNLOCK_TIMEOUT=5 "$repo_root/scripts/unlock.sh" >"$kc/a.log" 2>&1 &
  a=$!
  poll 20 test -s "$kc/calls" || { echo "A never reached docker" >&2; kill -9 "$a"; return 1; }
  a_dir=$(echo "$kc"/stage/.run.*)
  pkill -9 -f "^perl .*$kc/.unlock.lock" # A's main lock is gone; A's directory lock is not
  poll 5 lock_free "$kc/.unlock.lock" || { echo "lock still held after the helper was killed" >&2; kill -9 "$a"; return 1; }
  mkdir -p "$kc/stage/.run.young/web" "$kc/stage/.run.old/web" "$kc/outside"
  echo x >"$kc/stage/.run.young/web/f"
  echo x >"$kc/stage/.run.old/web/f"
  touch -t 200001010000 "$kc/stage/.run.old"
  echo keep >"$kc/outside/keep"
  ln -s "$kc/outside" "$kc/stage/.run.link"
  echo flat >"$kc/stage/db_tt_web_password"
  if [ "$sweeper" = naive ]; then
    rm -rf "$kc"/stage/.run.*
  else
    out=$(bash -c '. "$1/scripts/secrets-common.sh"; stage_dir=$2; sweep_stale' _ "$repo_root" "$kc/stage" 2>&1)
  fi
  [ -f "$a_dir/web/db_tt_worker_password" ] || [ -n "$(find "$a_dir" -type f -name 'db_tt_*' 2>/dev/null)" ] || { echo "the sweeper removed a live run's directory" >&2; kill -9 "$a"; return 1; }
  [ -d "$kc/stage/.run.young" ] || { echo "a young directory without .owner was swept" >&2; kill -9 "$a"; return 1; }
  [ ! -e "$kc/stage/.run.old" ] || { echo "an old directory without .owner was kept" >&2; kill -9 "$a"; return 1; }
  [ -f "$kc/outside/keep" ] && [ -L "$kc/stage/.run.link" ] || { echo "a symlinked .run.* was followed" >&2; kill -9 "$a"; return 1; }
  [ "$(cat "$kc/stage/db_tt_web_password")" = flat ] || { echo "a flat legacy file was touched" >&2; kill -9 "$a"; return 1; }
  # now the run dies; its directory lock dies with it, and the next sweep removes it
  kill -9 "$a"
  wait "$a" 2>/dev/null
  poll 5 lock_free "$a_dir/.owner" || { echo "the dead run's directory lock was never released" >&2; return 1; }
  out=$(bash -c '. "$1/scripts/secrets-common.sh"; stage_dir=$2; sweep_stale' _ "$repo_root" "$kc/stage" 2>&1)
  [ ! -e "$a_dir" ] && [[ $out == *'removed 1 staging directory'* ]] || { echo "the dead run's directory was not swept: $out" >&2; return 1; }
  [ -d "$kc/stage/.run.young" ] || { echo "young directory lost" >&2; return 1; }
}
check 'sweep_stale keeps a live run'"'"'s directory (main lock lost), a young one without .owner and symlinks; then removes the dead run'"'"'s directory' sweep_run real
kill_children
expect_fail 'a sweeper that does not take the directory lock removes the live run'"'"'s directory' sweep_run naive
kill_children
# a helper pid is never signalled or trusted: with the helper dead, an unrelated
# live process holding "its" recorded pid is neither seen as the lock nor killed
pid_reuse_run() {
  local fixture rc=0
  rm -rf "$kc/stage" "$kc/.unlock.lock"
  sleep 600 &
  fixture=$!
  bash -c '
    . "$1/scripts/secrets-common.sh"; lock_file=$2 lock_timeout=5 holds_lock=0
    acquire_lock || exit 1
    lock_valid || exit 11
    pkill -9 -f "^perl .*$2"
    for _ in $(seq 1 100); do [ "$(probe_flock "$2")" = free ] && break; sleep 0.05; done
    lock_helper_pid=$3
    lock_valid && exit 12
    release_lock
    exit 0' _ "$repo_root" "$kc/.unlock.lock" "$fixture" || rc=$?
  kill -0 "$fixture" 2>/dev/null || { echo "the unrelated process was signalled (rc $rc)" >&2; return 1; }
  kill -9 "$fixture"; wait "$fixture" 2>/dev/null
  [ "$rc" -eq 0 ] || { echo "lock_valid was fooled or failed (rc $rc)" >&2; return 1; }
}
check 'with the helper dead, lock_valid is false and release_lock signals nobody, even with a live process under a recorded pid' pid_reuse_run
rm -rf "$kc" "$repo_root/scripts/.unlock-nohelpercheck.sh" "$repo_root/scripts/.nolockcheck.sh"
# ── Early refusals clear stale staging, and only under the lock (M3) ──────

m3="$scratch/m3"
mkdir -p "$m3/stage/web" "$m3/stage/.run.crashed/web" "$m3/store"
echo stale >"$m3/stage/web/db_tt_web_password"
echo stale >"$m3/stage/.run.crashed/web/db_tt_web_password"
: >"$m3/stage/.run.crashed/.owner" # a crashed run's owner lock died with it
echo keep >"$m3/stage/db_tt_web_password"
rc=0
env TT_SECRETS_STORE="$m3/store" TT_SECRETS_STAGE="$m3/stage" TT_CONFIG="$legacy/config-op.yaml" ./scripts/unlock.sh >"$m3/refuse.log" 2>&1 || rc=$?
check 'a provider that is not ready exits 2 and clears the staging a crashed run left behind' bash -c "[ '$rc' -eq 2 ] && [ ! -e '$m3/stage/web' ] && [ ! -e '$m3/stage/.run.crashed' ]"
check '... but never the old flat ./run/secrets files (the only copy of a password)' bash -c "[ \"\$(cat '$m3/stage/db_tt_web_password')\" = keep ]"
check '... and the lock is released' lock_free "$m3/.unlock.lock"
# A live run holds the lock: the refusal waits, gives up, and touches nothing.
mkdir -p "$m3/stage/web"
echo live >"$m3/stage/web/db_tt_web_password"
hold_lock "$m3/.unlock.lock"
rc=0
env TT_UNLOCK_TIMEOUT=2 TT_SECRETS_STORE="$m3/store" TT_SECRETS_STAGE="$m3/stage" TT_CONFIG="$legacy/config-op.yaml" ./scripts/unlock.sh >"$m3/live.log" 2>&1 || rc=$?
check 'with a live unlock holding the lock, the same refusal gives up and leaves its staging and lock alone' bash -c "[ '$rc' -eq 1 ] && grep -q 'gave up waiting' '$m3/live.log' && [ -f '$m3/stage/web/db_tt_web_password' ]"
kill -9 "$holder" 2>/dev/null
wait "$holder" 2>/dev/null
holder=
rm -rf "$m3"

# ── A failure-log redactor that knows setup tokens (public CI) ────────────

# The first-run setup token is 43 base64url characters logged as setup_token;
# it is not hex, so a hex-only mask let it through.
fake_token=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
fake_pw=$(openssl rand -hex 24)
printf '{"time":"2026-01-01T00:00:00Z","level":"INFO","msg":"first-run setup token","setup_token":"%s","path":"/setup"}\nlevel=INFO password=%s msg=hello\nplain line stays\n' "$fake_token" "$fake_pw" >"$scratch/fake-web.log"
show_log "$scratch/fake-web.log" >"$scratch/fake-web.shown"
shown_clean() { ! grep -qF -e "$fake_token" -e "$fake_pw" "$scratch/fake-web.shown"; }
check 'a planted setup_token line (and a password=) is masked in the failure output' shown_clean
check '... while the rest of the line is kept' bash -c "grep -q 'first-run setup token' '$scratch/fake-web.shown' && grep -q 'plain line stays' '$scratch/fake-web.shown'"
old_redact() { sed -E 's/[0-9a-fA-F]{32,}/[REDACTED]/g'; }
old_redact <"$scratch/fake-web.log" >"$scratch/fake-web.old"
old_shows_token() { grep -qF -e "$fake_token" "$scratch/fake-web.old"; }
check 'negative: the old hex-only redactor really did print that setup token' old_shows_token
# Every script that prints container logs must do it through redact.
# unredacted_log_lines: from "file:line:text" lines on stdin, those that print container logs without redact.
unredacted_log_lines() {
  grep -E '(compose|docker|\]\})"? logs' | grep -vE 'redact|=\$\(|\| *grep|\| *sed|grep -q|grep -nE|^[^:]*:[0-9]+:[[:space:]]*#' || true
}
unredacted_log_prints() { (cd "$repo_root/scripts" && grep -n 'logs' ./*.sh | unredacted_log_lines); }
leftover=$(unredacted_log_prints)
check 'no script prints container logs without redact' [ -z "$leftover" ]
[ -z "$leftover" ] || printf '%s\n' "$leftover"
# shellcheck disable=SC2016 # literal script text
planted_line=$(printf '%s\n' './x.sh:9:  "${compose[@]}" logs --no-color --tail=60 || true' | unredacted_log_lines)
check 'negative: that filter flags an unredacted log print (the line the old compose-e2e had)' [ -n "$planted_line" ]

# ── Failure paths still delete ./run/secrets ──────────────────────────────

mv "$scratch/secrets/db_tt_web_password" "$scratch/web.saved"
rc=0
./scripts/unlock.sh >"$scratch/unlock-missing.log" 2>&1 || rc=$?
mv "$scratch/web.saved" "$scratch/secrets/db_tt_web_password"
if [ "$rc" -ne 0 ] && [ ! -e "$TT_SECRETS_STAGE" ] && grep -q 'db_tt_web_password is missing' "$scratch/unlock-missing.log"; then pass 'unlock with a missing secret fails, names the file and leaves no ./run/secrets'; else fail 'unlock with a missing secret fails, names the file and leaves no ./run/secrets'; fi

if "${compose[@]}" build >"$scratch/build.log" 2>&1; then pass 'build images'; else fail 'build images'; tail -20 "$scratch/build.log" | redact; exit 1; fi
# ── Sentinel probe: the production volumes are RAM-backed, owned, private ──

# For each service: create the service's real volume from compose.yaml, push a
# non-secret sentinel into it with unlock's own tar_owner helper and docker cp,
# then look from inside a container (service uid, read-only root, no caps) at
# the mounted filesystem. Any failed inspection fails the check; nothing is
# read as "empty" or "fine" because a command did not run.
"${compose[@]}" up --no-start --no-deps web worker migrate postgres >"$scratch/create.log" 2>&1 || { fail 'create the production volumes'; show_log "$scratch/create.log"; exit 1; }
mkdir -p "$scratch/sentinel-src"
printf 'not-a-secret\n' >"$scratch/sentinel-src/sentinel"
chmod 0600 "$scratch/sentinel-src/sentinel"
# probe_inspect CONTAINER UID: the inspection from inside the container.
probe_inspect() {
  local name=$1 uid=$2 out expect
  out=$(docker exec "$name" sh -c 'set -e
fstype=$(awk '"'"'$2 == "/run/secrets" { t = $3 } END { print t }'"'"' /proc/mounts)
echo "fstype=$fstype"
echo "dir=$(stat -c "%u:%g %a" /run/secrets)"
echo "file=$(stat -c "%u:%g %a" /run/secrets/sentinel)"
cat /run/secrets/sentinel >/dev/null
rm /run/secrets/sentinel
test ! -e /run/secrets/sentinel
echo read-and-unlinked' 2>/dev/null) || { printf 'probe: the inspection itself failed\n'; return 1; }
  expect=$(printf 'fstype=tmpfs\ndir=%s:%s 700\nfile=%s:%s 600\nread-and-unlinked' "$uid" "$uid" "$uid" "$uid")
  if [ "$out" != "$expect" ]; then
    printf 'probe: unexpected mount state:\n%s\n' "$out"
    return 1
  fi
}
# probe_volume NAME UID VOLUME OWNER: OWNER is the uid the pushed file is given.
probe_volume() {
  local name=$project-probe-$1 uid=$2 volume=$3 owner=$4
  docker rm -fv "$name" >/dev/null 2>&1
  docker create --name "$name" --user "$uid:$uid" --read-only --cap-drop ALL --security-opt no-new-privileges:true --entrypoint sleep -v "$volume:/run/secrets" threattracker-postgres:local 120 >/dev/null 2>&1 || { printf 'probe %s: docker create failed\n' "$1"; return 1; }
  docker start "$name" >/dev/null 2>&1 || { printf 'probe %s: docker start failed\n' "$1"; return 1; }
  (cd "$scratch/sentinel-src" && tar_owner "$owner" sentinel) | docker cp - "$name:/run/secrets/" >/dev/null 2>&1 || { printf 'probe %s: pushing the sentinel failed\n' "$1"; return 1; }
  probe_inspect "$name" "$uid"
}
probe_each_service() {
  local ok=0
  probe_volume web 65532 "${project}_secrets-web" 65532 || ok=1
  probe_volume worker 65532 "${project}_secrets-worker" 65532 || ok=1
  probe_volume migrate 65532 "${project}_secrets-migrate" 65532 || ok=1
  probe_volume postgres 70 "${project}_secrets-postgres" 70 || ok=1
  return "$ok"
}
check 'every production secrets volume is tmpfs, 0700 and owned by its service, takes a 0600 file owned by that uid, and the uid can read and unlink it' probe_each_service
# Negative: the probe has to be able to fail, for each thing it asserts.
docker volume create "$project-persist" >/dev/null 2>&1
expect_fail 'the probe rejects an ordinary disk-backed volume (not tmpfs)' probe_volume plain 65532 "$project-persist" 65532
expect_fail 'the probe rejects a file pushed with the wrong owner' probe_volume wrongowner 65532 "${project}_secrets-web" 0
expect_fail 'the probe fails loudly when the inspection cannot run (container does not exist)' probe_inspect "$project-probe-nonexistent" 65532
docker ps -aq --filter "name=$project-probe" | xargs docker rm -fv >/dev/null 2>&1
docker volume rm -f "$project-persist" >/dev/null 2>&1

# ── The config is readable by the service uid; TLS and config errors are clear ──

check 'uid 65532 can read the created config through the bind mount' config_readable_by_service
# These run the real web binary on the host, as the (non-root) host user, which
# stands in for a service uid that does not own the file.
if [ "$(id -u)" -ne 0 ]; then
  (cd "$repo_root" && go build -o "$scratch/tt" ./cmd/threattracker) || { fail 'build the threattracker binary'; exit 1; }
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$scratch/tls.key" -out "$scratch/tls.crt" -subj /CN=localhost -days 1 >/dev/null 2>&1
  chmod 0600 "$scratch/tls.key"
  mkdir -p "$scratch/webcfg"
  sed "s|^    mode: self-signed.*|    mode: files|; s|^    cert_file:.*|    cert_file: $scratch/tls.crt|; s|^    key_file:.*|    key_file: $scratch/tls.key|; s|^  port: 8443.*|  port: $TT_PORT|" "$repo_root/config/threattracker.example.yaml" >"$scratch/webcfg/threattracker.yaml"
  web_host() { # logfile: run web on the host with the scratch config until it exits
    TT_CONFIG="$scratch/webcfg/threattracker.yaml" TT_LISTEN="127.0.0.1:$TT_PORT" "$scratch/tt" web >"$1" 2>&1
  }
  chmod 0000 "$scratch/tls.key"
  web_host "$scratch/web-tls.log"
  chmod 0600 "$scratch/tls.key"
  check 'tls.mode files with a key the service cannot read fails with a clear message' bash -c "grep -q 'must be readable by uid 65532' '$scratch/web-tls.log'"
  # The normal start: the database password has not been delivered yet, so web
  # is locked and waits for it. The TLS error must be reported anyway, and web
  # must exit instead of waiting for a password it could never use.
  chmod 0000 "$scratch/tls.key"
  rc=0
  TT_DB_PASSWORD_FILE="$scratch/db-pw-late" bounded 20 "$scratch/web-tls-locked.log" env TT_CONFIG="$scratch/webcfg/threattracker.yaml" TT_LISTEN="127.0.0.1:$TT_PORT" "$scratch/tt" web || rc=$?
  chmod 0600 "$scratch/tls.key"
  check 'with the key unreadable and the DB password not yet delivered, web exits 1 with the clear TLS message (not just "locked")' bash -c "[ '$rc' -eq 1 ] && grep -q 'must be readable by uid 65532' '$scratch/web-tls-locked.log'"
  # Control: a readable key and the same undelivered password: web stays up, locked.
  TT_DB_PASSWORD_FILE="$scratch/db-pw-late" TT_CONFIG="$scratch/webcfg/threattracker.yaml" TT_LISTEN="127.0.0.1:$TT_PORT" "$scratch/tt" web >"$scratch/web-locked-ctl.log" 2>&1 &
  tt_pid=$!
  web_locked_up() { [ "$(curl -sk -o /dev/null -w '%{http_code}' "https://127.0.0.1:$TT_PORT/healthz")" = 503 ]; }
  check 'control: with a readable key web stays running and answers 503 locked' poll 30 web_locked_up
  check '... and logs no TLS error' bash -c "! grep -q 'TLS certificate unavailable' '$scratch/web-locked-ctl.log'"
  kill "$tt_pid" >/dev/null 2>&1
  wait "$tt_pid" 2>/dev/null
  tt_pid=
  chmod 0000 "$scratch/webcfg/threattracker.yaml"
  web_host "$scratch/web-cfg.log"
  chmod 0644 "$scratch/webcfg/threattracker.yaml"
  check 'an unreadable config fails web at start with a clear message' bash -c "grep -q 'configuration file cannot be read' '$scratch/web-cfg.log' && grep -q 'make it readable' '$scratch/web-cfg.log'"
  # Control: the same web, with a readable key and a config directory it cannot
  # write to, starts, serves, and says the directory is read-only.
  chmod 0555 "$scratch/webcfg"
  TT_CONFIG="$scratch/webcfg/threattracker.yaml" TT_LISTEN="127.0.0.1:$TT_PORT" "$scratch/tt" web >"$scratch/web-ro.log" 2>&1 &
  tt_pid=$!
  web_up() { curl -sk -o /dev/null "https://127.0.0.1:$TT_PORT/healthz"; }
  check 'control: with a readable key and a read-only config directory web starts and serves' poll 30 web_up
  kill "$tt_pid" >/dev/null 2>&1
  wait "$tt_pid" 2>/dev/null
  tt_pid=
  chmod 0755 "$scratch/webcfg"
  check '... and logs that the config directory is not writable' bash -c "grep -q 'configuration directory is not writable' '$scratch/web-ro.log'"
  check '... and the unreadable-key message is absent from the control run' bash -c "! grep -q 'must be readable by uid 65532' '$scratch/web-ro.log'"
else
  printf 'NOTE running as root: the host-side permission checks are skipped\n'
fi

rc=0
TT_UNLOCK_TIMEOUT=1 "$observe_unlock" >"$scratch/unlock-timeout.log" 2>&1 || rc=$?
# It must fail for the timeout, not for any other reason.
if [ "$rc" -ne 0 ] && grep -q '^unlock: timed out waiting for ' "$scratch/unlock-timeout.log" && [ ! -e "$TT_SECRETS_STAGE" ]; then pass 'unlock that times out fails with the timeout diagnostic and still deletes ./run/secrets'; else fail 'unlock that times out fails with the timeout diagnostic and still deletes ./run/secrets'; show_log "$scratch/unlock-timeout.log" | tail -5; fi

# A 1s timeout usually lands while postgres is initialising (always here on
# OrbStack), but on a fast runner it can land before postgres got its files, so
# the case is only checked when this run actually reached it.
if grep -q 'postgres is still initialising' "$scratch/unlock-timeout.log"; then
  pass 'the timeout hit while postgres was still initialising: its files are kept, and the log says why'
else
  printf 'NOTE the timeout came before postgres had its files (timing); the still-initialising case was not reached this run\n'
fi

# ── Unlock-and-delete (a) ─────────────────────────────────────────────────

if "$observe_unlock" >"$scratch/unlock1.log" 2>&1; then pass 'make unlock starts the stack and waits until secrets are loaded'; else fail 'make unlock starts the stack and waits until secrets are loaded'; show_log "$scratch/unlock1.log"; "${compose[@]}" ps -a; exit 1; fi

check_stage_gone() { [ ! -e "$TT_SECRETS_STAGE" ]; }
check_all_healthy() {
  for service in web worker postgres egress-proxy; do [ "$(health_of "$service")" = healthy ] || return 1; done
  [ "$(docker inspect -f '{{.State.Status}}:{{.State.ExitCode}}' "$(cid migrate)")" = exited:0 ]
}
check 'after unlock ./run/secrets does not exist' check_stage_gone
check 'after unlock every service is healthy and migrate exited 0' check_all_healthy

# ── Per-service delivery (b) ──────────────────────────────────────────────

check_mounts() { # service container
  python3 - "$1" "$2" "$project" "${3:-}" <<'PY'
import json, subprocess, sys
svc, cid, project, volume = sys.argv[1:]
try:
    item = json.loads(subprocess.check_output(["docker", "inspect", cid], stderr=subprocess.DEVNULL))[0]
except Exception:
    sys.exit(1)  # a container that cannot be inspected proves nothing
mine = volume or (project + "_secrets-" + svc)
secret = [m for m in item["Mounts"] if "secrets" in (m.get("Name") or "") or m["Destination"].startswith("/run/secrets")]
ok = len(secret) == 1 and secret[0]["Type"] == "volume" and secret[0].get("Name") == mine and secret[0]["Destination"] == "/run/secrets"
others = [m for m in item["Mounts"] if (m.get("Name") or "").startswith(project + "_secrets-") and m.get("Name") != mine]
if not ok or others:
    sys.exit(1)
# The volume must be RAM-backed: a plain named volume would keep the files on disk.
try:
    vol = json.loads(subprocess.check_output(["docker", "volume", "inspect", mine], stderr=subprocess.DEVNULL))[0]
except Exception:
    sys.exit(1)
opts = vol.get("Options") or {}
sys.exit(0 if vol.get("Driver") == "local" and opts.get("type") == "tmpfs" else 1)
PY
}
# What each container really received: the tar listings the observe variant
# took of the volume right after the push, not unlock's own printed manifest.
observed_files() { awk '$1 == "f" { print $6 }' "$scratch/observed/$1" 2>/dev/null | sort -u | tr '\n' ' '; }
# Every observed entry must be a 0600 file owned by the service's uid.
observed_owner_ok() { # service uid
  [ -s "$scratch/observed/$1" ] && ! awk -v uid="$2" '$1 == "d" { next } !($2 == 600 && $3 == uid && $4 == uid) { bad = 1 } END { exit !bad }' "$scratch/observed/$1"
}
expect_files() {
  case $1 in
    web) echo 'db_tt_web_password' ;;
    worker) echo 'db_tt_worker_password probe_secret worker_x25519.key' ;;
    migrate) echo 'db_tt_migrate_password' ;;
    postgres) echo 'db_postgres_password db_tt_migrate_password db_tt_web_password db_tt_worker_password' ;;
  esac | sorted_words
}
uid_of() { if [ "$1" = postgres ]; then echo 70; else echo 65532; fi; }
for service in web worker migrate postgres; do
  check "$service container received exactly its own secret files (observed in the volume)" [ "$(observed_files "$service")" = "$(expect_files "$service")" ]
  check "$service files arrived as 0600 owned by uid $(uid_of "$service")" observed_owner_ok "$service" "$(uid_of "$service")"
  check "$service mounts only its own RAM-backed (tmpfs) secrets volume" check_mounts "$service" "$(cid "$service")"
  consumed=$(volume_count "$(cid "$service")")
  check "$service holds no secret file in its volume after loading" [ "$consumed" = 0 ]
done

# Negative: each strengthened check has to be able to fail.
expect_fail 'the observed-files check rejects another service'"'"'s file list' [ "$(observed_files web)" = "$(expect_files worker)" ]
expect_fail 'the volume check fails for a container that does not exist (it is not read as "empty")' volume_count "$project-no-such-container"
docker volume create "$project-persist" >/dev/null 2>&1
# A fixture that fails to create must not count as "rejected": fail the suite.
docker create --name "$project-neg-3" --entrypoint sleep -v "$project-persist:/run/secrets" threattracker:local 1 >/dev/null 2>&1 || fail 'negative fixture (persistent volume) could not be created'
expect_fail 'the mount check rejects an ordinary persistent volume that is otherwise the web volume' check_mounts web "$project-neg-3" "$project-persist"

# Negative: the mount check must reject a service that sees another's secrets,
# and the old behaviour of one shared bind-mounted directory.
docker create --name "$project-neg-1" --entrypoint sleep \
  -v "${project}_secrets-web:/run/secrets" -v "${project}_secrets-worker:/other" threattracker:local 1 >/dev/null 2>&1 || fail 'negative fixture (cross-service volume) could not be created'
expect_fail 'mount check rejects a web container that also mounts the worker secrets volume' check_mounts web "$project-neg-1"
mkdir -p "$scratch/shared"
docker create --name "$project-bind" --entrypoint sleep -v "$scratch/shared:/run/secrets" threattracker:local 1 >/dev/null 2>&1 || fail 'negative fixture (bind mount) could not be created'
expect_fail 'mount check rejects the old single shared bind mount' check_mounts web "$project-bind"

# Negative: why a bind mount cannot be used. A running container keeps the
# directory it started with; deleting and recreating the host directory is
# invisible to it.
pitfall="$(cd -P "$scratch" && pwd)/pitfall"
mkdir -p "$pitfall"
echo x >"$pitfall/a"
docker create --name "$project-neg-2" --entrypoint sleep -v "$pitfall:/mnt" threattracker-postgres:local 30 >/dev/null 2>&1
docker start "$project-neg-2" >/dev/null 2>&1
rm -rf "$pitfall"
mkdir -p "$pitfall"
echo y >"$pitfall/b"
if docker exec "$project-neg-2" ls /mnt/b >/dev/null 2>&1; then
  printf 'NOTE this Docker run followed the recreated host directory, so the bind mount pitfall did not reproduce (it is timing dependent on OrbStack)\n'
else
  pass 'negative: a running container does not see a deleted-and-recreated bind-mounted directory (why compose uses volumes)'
fi
docker rm -fv "$project-neg-2" >/dev/null 2>&1

# ── Negative proof for (a): a variant that forgets to delete ──────────────

# shellcheck disable=SC2016 # the pattern is literal text of unlock.sh
sed 's/^ *clear_own_stage$/:/' "$repo_root/scripts/unlock.sh" >"$broken_unlock"
chmod +x "$broken_unlock"
"$broken_unlock" >/dev/null 2>&1
expect_fail 'the ./run/secrets-deleted check fails against an unlock that leaves it behind' check_stage_gone
# The variant left the staging copy behind, which shows its layout: one
# directory per run (0700) with one directory per service (0700) holding only that service's files (0600).
stage_ok=1
run_stage=$(echo "$TT_SECRETS_STAGE"/.run.*)
[ -d "$run_stage" ] && [ "$(mode_of "$run_stage")" = 700 ] || stage_ok=0
for service in web worker migrate postgres; do
  [ "$(mode_of "$run_stage/$service")" = 700 ] || stage_ok=0
  [ "$(find "$run_stage/$service" -type f -exec basename {} \; | sorted_words)" = "$(expect_files "$service")" ] || stage_ok=0
  for f in "$run_stage/$service"/*; do [ "$(mode_of "$f")" = 600 ] || stage_ok=0; done
done
check 'the staged copy is one 0700 directory per service holding only its own 0600 files' [ "$stage_ok" -eq 1 ]
rm -rf "$TT_SECRETS_STAGE"
rm -f "$broken_unlock"
./scripts/unlock.sh >"$scratch/unlock-noop.log" 2>&1
# Only migrate, a one-shot job that is started again on every unlock, gets files.
check 'unlock on a loaded stack delivers to no loaded service and deletes ./run/secrets again' bash -c "! grep -E '^unlock: delivered to (web|worker|postgres)' '$scratch/unlock-noop.log' && [ ! -e '$TT_SECRETS_STAGE' ]"

# ── The file:// resolver ──────────────────────────────────────────────────

worker_logs=$("${compose[@]}" logs --no-color worker 2>/dev/null)
check 'worker resolved the one valid file:// reference' grep -q '"msg":"worker secrets loaded","file_refs":1' <<<"$worker_logs"
check 'worker refused the out-of-bounds file:// reference' grep -q 'could not read a file secret reference","ref":"file:///etc/passwd"' <<<"$worker_logs"

# ── Memory only: the database comes back with the files long gone (c) ────

"${compose[@]}" restart postgres >/dev/null 2>&1
if wait_healthy postgres 90; then pass 'postgres restarts without needing unlock (its data directory keeps the role passwords)'; else fail 'postgres restarts without needing unlock'; fi
last_seen_id=$(psql_tt 'SELECT COALESCE(max(id), 0) FROM tt.config_versions')
printf '# secrets-e2e reconnect %s\n' "$$" >>"$TT_CONFIG"
edited_hash=$(sha256 <"$TT_CONFIG" | awk '{print $1}')
web_wrote=0
for _ in $(seq 1 60); do
  n=$(psql_tt "SELECT count(*) FROM tt.config_versions WHERE id > $last_seen_id AND file_hash = '$edited_hash'") || n=0
  [ "$n" = 1 ] && { web_wrote=1; break; }
  sleep 1
done
check 'web reconnects to the restarted database with its in-memory password' [ "$web_wrote" -eq 1 ]
check 'worker reports healthy again after the database restart' wait_healthy worker 60
# Healthy can be stale; a fresh authenticated connection by tt_worker after the
# restart can only come from the worker using its in-memory password.
worker_reconnected=0
for _ in $(seq 1 60); do
  n=$(psql_tt "SELECT count(*) FROM pg_stat_activity WHERE usename = 'tt_worker' AND backend_start > pg_postmaster_start_time()") || n=0
  [ "${n:-0}" -ge 1 ] && { worker_reconnected=1; break; }
  sleep 1
done
check 'worker opened a fresh database connection after the restart (not stale health)' [ "$worker_reconnected" -eq 1 ]

# ── Locked state and recovery (d) ─────────────────────────────────────────

restarted_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
unlocks_before=$(psql_tt "SELECT count(*) FROM tt.audit_log WHERE action = 'unlock' AND detail_json->>'was_locked' = 'true'")
"${compose[@]}" restart worker web >/dev/null 2>&1
# Wait for the restarted services to come up locked, not for a fixed time.
both_locked() { poll 90 locked_now worker && poll 90 locked_now web; }
check 'the restarted worker and web come up locked' both_locked
worker_hc=0
docker exec "$(cid worker)" /threattracker healthcheck --worker >"$scratch/hc-worker.log" 2>&1 || worker_hc=$?
check 'a restarted worker reports locked: health returns 503 with the body "locked"' bash -c "[ '$worker_hc' -ne 0 ] && grep -q 'returned 503 .*: locked' '$scratch/hc-worker.log'"
check 'worker logs one clear line that names make unlock' bash -c "[ \"\$(docker logs --since '$restarted_at' '$(cid worker)' 2>&1 | grep -c 'worker is locked.*make unlock')\" = 1 ]"
web_hc=0
docker exec "$(cid web)" /threattracker healthcheck >"$scratch/hc-web.log" 2>&1 || web_hc=$?
check 'a restarted web is unhealthy and says it is locked' bash -c "[ '$web_hc' -ne 0 ] && grep -q 'returned 503 .*: locked' '$scratch/hc-web.log'"
web_code=$(curl -sk -o "$scratch/web-locked.body" -w '%{http_code}' "https://127.0.0.1:$TT_PORT/healthz") || web_code=000
check 'a locked web answers /healthz over HTTPS with 503 and the body "locked"' bash -c "[ '$web_code' = 503 ] && [ \"\$(cat '$scratch/web-locked.body')\" = locked ]"
other_code=$(curl -sk -o /dev/null -w '%{http_code}' "https://127.0.0.1:$TT_PORT/api/auth/state") || other_code=000
check 'every other route is 503 while web is locked' [ "$other_code" = 503 ]
check 'web logs the locked line' bash -c "docker logs --since '$restarted_at' '$(cid web)' 2>&1 | grep -q 'web is locked.*make unlock'"
check 'locked services do not crash-loop' bash -c "[ \"\$(docker inspect -f '{{.RestartCount}}' '$(cid worker)')\" = 0 ] && [ \"\$(docker inspect -f '{{.RestartCount}}' '$(cid web)')\" = 0 ]"
if ./scripts/unlock.sh >"$scratch/unlock2.log" 2>&1; then pass 'make unlock brings the locked services back'; else fail 'make unlock brings the locked services back'; show_log "$scratch/unlock2.log"; fi
check 'after the second unlock every service is healthy' check_all_healthy
check './run/secrets is gone after the second unlock' check_stage_gone
check 'only the locked services were given files again' bash -c "! grep -q 'delivered to postgres' '$scratch/unlock2.log' && grep -q 'delivered to worker' '$scratch/unlock2.log' && grep -q 'delivered to web' '$scratch/unlock2.log'"
unlocks_after=$(psql_tt "SELECT count(*) FROM tt.audit_log WHERE action = 'unlock' AND detail_json->>'was_locked' = 'true'")
check 'the worker wrote an unlock row to tt.audit_log' [ "${unlocks_after:-0}" -gt "${unlocks_before:-0}" ]
check 'the audit detail names a count of files, never a value' bash -c "[ \"\$(docker exec --user postgres '$(cid postgres)' psql -X -q -A -t -U postgres -d threattracker -c \"SELECT count(*) FROM tt.audit_log WHERE action='unlock' AND detail_json ? 'secret_files'\")\" -ge 1 ]"

# ── Unlock is serialised (M2) ─────────────────────────────────────────────

lock_file="$(dirname -- "$TT_SECRETS_STAGE")/.unlock.lock"
live_sentinel="$TT_SECRETS_STAGE/.run.live/web/sentinel"
# (Its .owner is unlocked, as a dead run's would be: only the main lock keeps these runs out.)
sentinel() { mkdir -p "$(dirname -- "$live_sentinel")" && echo sentinel >"$live_sentinel" && : >"$TT_SECRETS_STAGE/.run.live/.owner"; }

# A second run waits for the first (held by a live process) and leaves its staging alone.
hold_lock "$lock_file"
sentinel
TT_UNLOCK_TIMEOUT=60 ./scripts/unlock.sh >"$scratch/unlock-wait.log" 2>&1 &
waiter=$!
poll 30 grep -q 'another unlock is running' "$scratch/unlock-wait.log"
check 'a second unlock waits while another holds the lock' bash -c "kill -0 $waiter && grep -q 'another unlock is running' '$scratch/unlock-wait.log'"
check '... and it did not delete the first unlock'"'"'s staging' [ -f "$live_sentinel" ]
kill -9 "$holder"
wait "$holder" 2>/dev/null
holder=
if wait "$waiter"; then pass 'the waiting unlock runs once the holder is gone'; else fail 'the waiting unlock runs once the holder is gone'; fi
check 'afterwards ./run/secrets is gone and the lock is free' bash -c "[ ! -e '$TT_SECRETS_STAGE' ]" 
check '... the lock is free' lock_free "$lock_file"

# It gives up with a clear message instead of waiting forever.
hold_lock "$lock_file"
sentinel
rc=0
TT_UNLOCK_TIMEOUT=2 ./scripts/unlock.sh >"$scratch/unlock-giveup.log" 2>&1 || rc=$?
check 'a second unlock gives up with a clear message and leaves the first run'"'"'s staging' bash -c "[ '$rc' -ne 0 ] && grep -q 'gave up waiting' '$scratch/unlock-giveup.log' && [ -f '$live_sentinel' ]"
check '... and the first run still holds the lock' lock_held "$lock_file"

# Negative: without the lock the same second run destroys the first run's staging.
# shellcheck disable=SC2016 # the pattern is literal text of unlock.sh
sed 's/^acquire_lock$/:/; s/^ *require_lock$/:/' "$repo_root/scripts/unlock.sh" >"$broken_unlock"
chmod +x "$broken_unlock"
"$broken_unlock" >/dev/null 2>&1
expect_fail 'the staging-survives check fails against an unlock without the lock' [ -f "$live_sentinel" ]
rm -f "$broken_unlock"
kill -9 "$holder" 2>/dev/null
wait "$holder" 2>/dev/null
holder=
rm -rf "$TT_SECRETS_STAGE"

# A holder that was killed leaves a lock file and staging behind: the next unlock
# takes the lock at once (no waiting message) and clears that staging.
hold_lock "$lock_file"
sentinel
kill -9 "$holder"
wait "$holder" 2>/dev/null
holder=
rc=0
TT_UNLOCK_TIMEOUT=60 ./scripts/unlock.sh >"$scratch/unlock-killed.log" 2>&1 || rc=$?
check 'after the holder was killed with SIGKILL, unlock runs at once, without waiting or reaping' bash -c "[ '$rc' -eq 0 ] && ! grep -q 'waiting for it' '$scratch/unlock-killed.log' && ! grep -q 'stale' '$scratch/unlock-killed.log'"
check '... and the killed run'"'"'s staging is gone' bash -c "[ ! -e '$TT_SECRETS_STAGE' ]"

# Two real unlocks started together both succeed, one after the other.
./scripts/unlock.sh >"$scratch/unlock-race1.log" 2>&1 &
race1=$!
./scripts/unlock.sh >"$scratch/unlock-race2.log" 2>&1 &
race2=$!
race_ok=1
wait "$race1" || race_ok=0
wait "$race2" || race_ok=0
check 'two unlocks started together both succeed' [ "$race_ok" -eq 1 ]
check '... one of them waited for the other' bash -c "grep -q 'another unlock' '$scratch/unlock-race1.log' '$scratch/unlock-race2.log'"
check '... and nothing is left behind' bash -c "[ ! -e '$TT_SECRETS_STAGE' ]"
check '... and the lock is free' lock_free "$lock_file"
check 'every service is still healthy after the concurrent unlocks' check_all_healthy

# ── A loaded service that is unhealthy for another reason gets no second copy ──

psql_tt "ALTER ROLE tt_worker NOLOGIN" >/dev/null
psql_tt "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE usename = 'tt_worker'" >/dev/null
worker_db_down() {
  local out
  out=$(docker exec "$(cid worker)" /threattracker healthcheck --worker 2>&1) || true
  [[ $out == *'database unavailable'* ]]
}
worker_down=0
for _ in $(seq 1 40); do worker_db_down && { worker_down=1; break; }; sleep 1; done
# Docker's own status lags the endpoint by its interval and retries: wait until it agrees.
for _ in $(seq 1 90); do [ "$(health_of worker)" = unhealthy ] && break; sleep 1; done
check 'the worker is loaded but unhealthy (its database login is refused)' bash -c "[ '$worker_down' -eq 1 ] && [ \"$(health_of worker)\" = unhealthy ]"
rc=0
TT_UNLOCK_TIMEOUT=20 ./scripts/unlock.sh >"$scratch/unlock-loaded.log" 2>&1 || rc=$?
check 'unlock does not push a second password copy to the loaded-but-unhealthy worker' bash -c "! grep -q 'delivered to worker' '$scratch/unlock-loaded.log'"
loaded_ok=0
if [ "$rc" -ne 0 ] && grep -q 'timed out waiting for worker' "$scratch/unlock-loaded.log"; then loaded_ok=1; fi
check '... and it reports the worker as the thing that never became healthy' [ "$loaded_ok" -eq 1 ]
if [ "$loaded_ok" -ne 1 ]; then printf '(unlock exit %s) last lines of the unlock output:\n' "$rc"; show_log "$scratch/unlock-loaded.log" | tail -15; fi
check '... the worker volume stays empty' [ "$(volume_count "$(cid worker)")" = 0 ]
psql_tt "ALTER ROLE tt_worker LOGIN" >/dev/null
rc=0
TT_UNLOCK_TIMEOUT=90 ./scripts/unlock.sh >"$scratch/unlock-loaded2.log" 2>&1 || rc=$?
check 'once the database login is back, unlock completes without delivering to the worker' bash -c "[ '$rc' -eq 0 ] && ! grep -q 'delivered to worker' '$scratch/unlock-loaded2.log'"

# ── A failed run scrubs what it delivered ─────────────────────────────────

# web has no shell, so the scrub overwrites its files with empty ones; empty
# counts as missing, so web stays locked and keeps waiting.
web_files_empty() { # all files in the web volume have size 0 (and the listing worked)
  docker cp "$(cid web):/run/secrets/." - >"$scratch/web-vol.tar" 2>/dev/null || return 1
  tar_list <"$scratch/web-vol.tar" >"$scratch/web-vol.list" 2>/dev/null || return 1
  ! awk '$1 == "f" && $5 != 0 { bad = 1 } END { exit !bad }' "$scratch/web-vol.list"
}
web_has_file() { [ -n "$(volume_files "$(cid web)")" ]; }
# Negative variant first: the same failing run with the scrub disabled leaves the password in web's volume.
# shellcheck disable=SC2016 # the pattern is literal text of unlock.sh
sed 's/^ *scrub_delivered$/:/' "$failing_unlock" >"$broken_unlock"
chmod +x "$broken_unlock"
"${compose[@]}" restart web >/dev/null 2>&1
check 'web is locked again before the unscrubbed variant runs' poll 90 locked_now web
"$broken_unlock" >"$scratch/unlock-failing-noscrub.log" 2>&1
expect_fail 'the scrubbed-volume check fails against a failing unlock that does not scrub' web_files_empty
docker unpause "$(cid web)" >/dev/null 2>&1
rm -f "$broken_unlock"
wait_healthy web 60 || true
"${compose[@]}" restart web >/dev/null 2>&1
check 'web is locked again before the failing variant runs' poll 90 locked_now web
rc=0
"$failing_unlock" >"$scratch/unlock-failing.log" 2>&1 || rc=$?
check 'a failing unlock exits non-zero after delivering to web' bash -c "[ '$rc' -ne 0 ] && grep -q 'delivered to web' '$scratch/unlock-failing.log'"
web_scrubbed() { web_files_empty && web_has_file; }
check '... and the cleanup left web with only empty files' web_scrubbed
check '... and ./run/secrets is gone and the lock is free' bash -c "[ ! -e '$TT_SECRETS_STAGE' ]" 
check '... the lock is free again' lock_free "$lock_file"
docker unpause "$(cid web)" >/dev/null 2>&1
poll 60 answers_now web
web_still_locked=0
web_hc_out=$(docker exec "$(cid web)" /threattracker healthcheck 2>&1) || true
[[ $web_hc_out == *': locked'* ]] && web_still_locked=1
check '... web is still locked, not wedged by the empty files' [ "$web_still_locked" -eq 1 ]
if ./scripts/unlock.sh >"$scratch/unlock-after-fail.log" 2>&1; then pass 'a normal unlock then brings web back'; else fail 'a normal unlock then brings web back'; show_log "$scratch/unlock-after-fail.log"; fi
rm -f "$failing_unlock"

# ── A password-shaped value inside a wrapped error is never logged (M5) ──

# TT_DB_SSLMODE is echoed back in the error for an invalid value, so planting a
# generated-style password there puts it inside a wrapped error that migrate
# logs. Run on the host: the container needs no part in the redaction.
planted=$(openssl rand -hex 24)
control=$(openssl rand -hex 23)
printf 'pw\n' >"$scratch/plant-password"
chmod 0600 "$scratch/plant-password"
plant_run() { # value -> stderr of migrate with that value as the ssl mode
  TT_DB_PASSWORD_FILE="$scratch/plant-password" TT_DB_USER=tt_migrate TT_DB_SSLMODE="$1" go run ./cmd/threattracker migrate >/dev/null 2>"$scratch/plant.err"
  cat "$scratch/plant.err"
}
plant_out=$(plant_run "$planted")
control_out=$(plant_run "$control")
check 'the planted value reached the logger: the error line is there' grep -q '"msg":"migrate"' <<<"$plant_out"
no_planted() { case $1 in *"$planted"*) return 1 ;; esac; return 0; }
check 'a 48-hex password-shaped value inside a wrapped error is redacted' no_planted "$plant_out"
check '... and replaced by [REDACTED]' grep -q 'REDACTED' <<<"$plant_out"
no_control() { case $1 in *"$control"*) return 1 ;; esac; return 0; }
expect_fail 'control: a value that is not password-shaped (46 hex digits) does reach the log, so the plant path is real' no_control "$control_out"

# ── The secret file reader enforces its boundary (M4) ────────────────────

# web, worker and migrate all read their database password through the same
# reader. It must refuse a symlink, a group/world-readable file and a huge file,
# and its error names the path, never the content.
reader_value=$(openssl rand -hex 24)
read_run() { # password-file -> stderr of migrate
  TT_DB_PASSWORD_FILE="$1" TT_DB_USER=tt_migrate go run ./cmd/threattracker migrate >/dev/null 2>"$scratch/reader.err" || true
  cat "$scratch/reader.err"
}
printf '%s\n' "$reader_value" >"$scratch/reader-ok"
chmod 0600 "$scratch/reader-ok"
ln -sf "$scratch/reader-ok" "$scratch/reader-link"
printf '%s\n' "$reader_value" >"$scratch/reader-public"
chmod 0644 "$scratch/reader-public"
head -c 70000 /dev/zero | tr '\0' 'a' >"$scratch/reader-big"
chmod 0600 "$scratch/reader-big"
link_err=$(read_run "$scratch/reader-link")
public_err=$(read_run "$scratch/reader-public")
big_err=$(read_run "$scratch/reader-big")
contains() { [[ $1 == *"$2"* ]]; }
check 'a symlinked secret file is refused' contains "$link_err" 'symbolic links'
check 'a group/world-readable secret file is refused' contains "$public_err" 'readable by group or others'
check 'an oversized secret file is refused' contains "$big_err" 'larger than'
negative_reader_ok() { contains "$link_err" 'readable by group or others'; }
expect_fail 'the reader checks do not pass on the wrong message (a symlink is not reported as a permission problem)' negative_reader_ok
reader_leak=0
for out in "$link_err" "$public_err" "$big_err"; do case $out in *"$reader_value"*) reader_leak=1 ;; esac; done
check 'none of those errors contains the file content' [ "$reader_leak" -eq 0 ]

# ── No secret in logs, inspect output or script output (e) ───────────────

contains_secret() { # text
  for v in "${secret_values[@]}"; do
    case $1 in *"$v"*) return 0 ;; esac
  done
  return 1
}
all_logs=$("${compose[@]}" logs --no-color 2>&1)
all_inspect=$(docker inspect "$(cid web)" "$(cid worker)" "$(cid migrate)" "$(cid postgres)" "$(cid egress-proxy)" 2>&1)
script_output=$(cat "$scratch"/*.log)
no_secret() { ! contains_secret "$1"; }
check 'no secret value appears in any service log' no_secret "$all_logs"
check 'no secret value appears in docker inspect output (env, args, labels)' no_secret "$all_inspect"
check 'no secret value appears in the output of init, unlock or the build' no_secret "$script_output"
# Negative: the scan has to be able to find a value.
expect_fail 'the secret scan reports a hit when a value is present' no_secret "$all_logs ${secret_values[0]}"

# ── A failed first start scrubs postgres too, once it has initialised ─────

# Postgres reads its files only while it initialises an empty data directory,
# and stopping that halfway would leave a database without roles, so a failing
# run keeps them until the image has logged the end of its init. These two
# variants fail right after postgres is healthy and its init has finished; the
# one with the scrub disabled shows what the files would otherwise do.
pgfail_unlock="$repo_root/scripts/.unlock-pgfail.sh"
pgnoscrub_unlock="$repo_root/scripts/.unlock-pgnoscrub.sh"
python3 - "$repo_root/scripts/unlock.sh" "$pgfail_unlock" "$pgnoscrub_unlock" <<'PY'
import sys
src, scrub, noscrub = sys.argv[1:]
text = open(src).read()
anchor = "wait_for 'postgres to be healthy' postgres is_healthy postgres\n"
assert anchor in text
text = text.replace(anchor, anchor + "wait_for 'postgres to finish initialising' postgres postgres_initialised\nexit 1\n", 1)
open(scrub, "w").write(text)
assert "\n        scrub_delivered\n" in text
open(noscrub, "w").write(text.replace("\n        scrub_delivered\n", "\n        :\n", 1))
PY
chmod +x "$pgfail_unlock" "$pgnoscrub_unlock"
pg_volume_empty() { [ "$(volume_count "$(cid postgres)")" = 0 ]; }
"${compose[@]}" down -v --remove-orphans >/dev/null 2>&1
rc=0
"$pgnoscrub_unlock" >"$scratch/unlock-pgnoscrub.log" 2>&1 || rc=$?
check 'negative variant: a failing first start without the scrub leaves the 4 files in postgres'"'"'s volume' bash -c "[ '$rc' -ne 0 ]"
expect_fail 'the postgres-volume-empty check fails against the variant that does not scrub' pg_volume_empty
"${compose[@]}" down -v --remove-orphans >/dev/null 2>&1
rc=0
"$pgfail_unlock" >"$scratch/unlock-pgfail.log" 2>&1 || rc=$?
check 'a failing first start, after postgres finished initialising, exits non-zero and deletes ./run/secrets' bash -c "[ '$rc' -ne 0 ] && grep -q 'delivered to postgres' '$scratch/unlock-pgfail.log' && [ ! -e '$TT_SECRETS_STAGE' ]"
check '... and scrubbed postgres'"'"'s delivered files' pg_volume_empty
rm -f "$pgfail_unlock" "$pgnoscrub_unlock"
