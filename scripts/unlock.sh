#!/usr/bin/env bash
# ThreatTracker unlock: load startup secrets, hand them to the containers, then
# delete them from disk (design §4.7 "Startup (unlock)"). Run by `make up` and
# `make unlock`.
#
#  1. Remove what crashed runs left (sweep_stale: only directories whose owner
#     is dead), then copy each service's files from the provider store (./secrets,
#     or the macOS Keychain, read on this host with `security find-generic-password
#     -w`) into ./run/secrets/.run.XXXXXX/<service>/ (a directory of this run
#     alone; directories 0700, files 0600). Only the worker is given the
#     file:// and keychain:// references of the config and the sealing key.
#  2. Start the stack in dependency order and push those files into each
#     running container with `docker cp`. The target is a RAM-backed volume
#     owned by the service's uid; compose.yaml explains why it is not a bind
#     mount. This works the same on macOS and on native Linux, where host files
#     owned by the host user are unreadable by container uids 65532 and 70 and
#     nothing may be made world-readable.
#  3. Wait until every service reports healthy, which each one does only after
#     it has loaded its secrets into memory, and migrate has exited 0.
#  4. Delete this run's own staging (and ./run/secrets once it is empty), also
#     when anything above fails (trap).
#
# Honours COMPOSE_PROJECT_NAME and COMPOSE_FILE like docker compose does.
# TT_UNLOCK_TIMEOUT (seconds, default 180) bounds each wait.

set -euo pipefail

# shellcheck source=secrets-common.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/secrets-common.sh"

# Delivered containers are tracked so a failed run can scrub them.
delivered=()
holds_lock=0
run_dir=
lock_file=$(dirname -- "$stage_dir")/.unlock.lock
timeout=${TT_UNLOCK_TIMEOUT:-180}
lock_timeout=$timeout

# Overwrite what this run delivered with empty files, so a failed run does not
# leave a password in a container that never loaded it. Empty counts as missing
# to the services, so a locked one keeps waiting.
scrub_delivered() {
  local entry service uid names name
  for entry in "${delivered[@]}"; do
    service=${entry%%:*} uid=${entry#*:}
    if [ "$service" = postgres ]; then
      # Its first initialisation still needs the files, and removing them
      # halfway would leave a database without roles (the next start would see
      # an initialised data directory and skip the role script). Once the image
      # has logged the end of the init process they can go; before that they
      # are kept, in a RAM volume that is gone when the container stops, and
      # this is said so the operator knows.
      if postgres_initialised; then
        docker exec "$(container_of postgres)" sh -c 'rm -f /run/secrets/*' >/dev/null 2>&1 || true
      else
        printf 'unlock: postgres is still initialising, so its secret files stay in its RAM volume until it finishes or is stopped\n' >&2
      fi
      continue
    fi
    names=$(service_files "$service")
    [ "$service" = worker ] && names="$names $worker_refs"
    mkdir -p "$run_dir/.scrub/$service"
    for name in $names; do
      : >"$run_dir/.scrub/$service/$name"
    done
    # shellcheck disable=SC2086 # names are plain file names
    (cd "$run_dir/.scrub/$service" && tar_owner "$uid" $names) |
      docker cp - "$(container_of "$service"):/run/secrets/" >/dev/null 2>&1 || true
  done
}

# What an earlier layout staged: fixed per-service directories directly under
# ./run/secrets. No run of this layout creates them, so removing them under the
# lock cannot reach a live run's staging. Files directly in ./run/secrets are the
# old flat layout, possibly the only copy of a password, so they are never
# touched here; adopt_legacy is the only thing that removes them, and only after
# copying them.
clear_legacy_stage() {
  rm -rf "${stage_dir:?}/web" "${stage_dir:?}/worker" "${stage_dir:?}/migrate" "${stage_dir:?}/postgres" "${stage_dir:?}/.scrub"
}

# Removes this run's own directory and nothing else, whatever state the lock is
# in. Crashed runs' directories are sweep_stale's business, never cleanup's: it
# deletes a directory only under that directory's own lock, which this run's
# helper holds until the directory is gone.
clear_own_stage() {
  [ -z "$run_dir" ] || rm -rf "${run_dir:?}"
  run_dir=
  rmdir "$stage_dir" 2>/dev/null || true
}

# Installed before anything that can fail. It touches only what this run owns:
# a run that never took the lock leaves the other run's staging alone, and a
# run whose lock was lost (its helper died) removes its own directory and
# nothing else: no scrub (it could blank files another run delivered), no sweep.
cleanup() {
  local status=$?
  trap - EXIT
  if [ "$holds_lock" -eq 1 ]; then
    if lock_valid; then
      if [ "$status" -ne 0 ] && [ "${#delivered[@]}" -gt 0 ]; then
        scrub_delivered
      fi
    else
      lock_lost_message
      [ "$status" -ne 0 ] || status=1
    fi
    clear_own_stage
    release_lock
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Every refusal below comes after the lock and the sweep, so a rejected provider
# or a missing docker still clears what a crashed run left. The sweep removes
# only directories whose owner is dead (never a live run's).
acquire_lock
clear_legacy_stage
sweep_stale

provider=$(config_provider)
if provider_not_ready "$provider" unlock; then
  exit 2
fi

cd "$repo_root"

# An interrupted `make rotate-key` can leave the new sealing key beside the old
# one. Delivering the old key would leave the worker unable to open the values
# the config now holds, so stop and let init finish or abandon the rotation.
if [ "$provider" = keychain ]; then
  kc_setup || exit 1
  if kc_exists "$sealing_key_name.next"; then
    printf 'unlock: %s.next in the macOS Keychain (service %s) is a sealing key left by an interrupted rotation; run "make init" to finish it, then retry\n' "$sealing_key_name" "$kc_service" >&2
    exit 1
  fi
elif [ -e "$store_dir/$sealing_key_name.next" ] || [ -L "$store_dir/$sealing_key_name.next" ]; then
  printf 'unlock: %s.next in %s is a sealing key left by an interrupted rotation; run "make init" to finish it, then retry\n' "$sealing_key_name" "$store_dir" >&2
  exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
  printf 'unlock: docker is not on PATH\n' >&2
  exit 1
fi

# An old flat ./run/secrets holds the only copy of the passwords an existing
# Postgres volume was initialised with. Adopt them before staging deletes them.
adopt_legacy
if [ "$adopted" -gt 0 ]; then
  printf 'unlock: adopted %s password(s) from the old ./run/secrets into ./secrets\n' "$adopted" >&2
fi
if [ "$legacy_unsafe" -gt 0 ]; then
  printf 'unlock: the old ./run/secrets holds %s file(s) that differ from ./secrets or could not be copied; compare them, or run "make init" and fix the store, then retry. Nothing was deleted.\n' "$legacy_unsafe" >&2
  exit 1
fi

# The compose file needs the published address and port to parse at all.
if [ -z "${TT_BIND_ADDR:-}" ] || [ -z "${TT_PORT:-}" ]; then
  bind=$("$repo_root/scripts/read-bind.sh")
  TT_BIND_ADDR=${bind% *}
  TT_PORT=${bind#* }
fi
export TT_BIND_ADDR TT_PORT

compose() { docker compose "$@"; }

# ── 1. Stage ──────────────────────────────────────────────────────────────

# The worker also needs every file:// reference in the config, but never a
# startup secret that belongs to another service.
worker_refs=$(config_file_refs)
for name in $worker_refs; do
  if is_reserved_for_worker "$name"; then
    printf 'unlock: the config has a file:// reference to %s, a startup secret that belongs to another service; remove or rename it\n' "$name" >&2
    exit 1
  fi
  if has_keychain_prefix "$name"; then
    printf 'unlock: the config has a file:// reference to %s; the keychain. prefix (in any letter case) is reserved for macOS Keychain values; use a different file name\n' "$name" >&2
    exit 1
  fi
done
# keychain:// references are read from the Keychain here, on the host (the
# containers cannot reach it), and delivered to the worker as keychain.<item>.
# They are checked first: the configured service, a plain item name, and not a
# startup secret that belongs to another service.
keychain_refs=$(config_keychain_refs)
if [ -n "$keychain_refs" ]; then
  if ! keychain_available; then
    printf 'unlock: the config has keychain:// references, and the macOS Keychain is not available on this system (%s)\n' "$(keychain_os)" >&2
    exit 1
  fi
  kc_setup || exit 1
  for ref in $keychain_refs; do
    ref_service=${ref%%/*} ref_item=${ref#*/}
    if [ "$ref_service" != "$kc_service" ] || [ "$ref_item" = "$ref" ] || ! keychain_item_ok "$ref_item"; then
      printf 'unlock: the config has the keychain reference keychain://%s; it must look like keychain://%s/<item> (lower-case letters, digits, dot, dash, underscore)\n' "$ref" "$kc_service" >&2
      exit 1
    fi
    if is_reserved_for_worker "$ref_item"; then
      printf 'unlock: the config has a keychain:// reference to %s, a startup secret that belongs to another service; remove or rename it\n' "$ref_item" >&2
      exit 1
    fi
    worker_refs="$worker_refs keychain.$ref_item"
  done
fi

# Two references that stage to names equal when letters are folded would be one
# file on a case-insensitive file system (macOS): one value would overwrite the
# other. (A reference to the worker's own password file in other letter case is
# the same file with the same content, and stays allowed.) The worker's own
# startup files are staged first, so they take part: a reference named
# DB_TT_WORKER_PASSWORD would overwrite the staged db_tt_worker_password.
seen_names=$(service_files worker)
for name in $worker_refs; do
  lower=$(printf '%s' "$name" | tr '[:upper:]' '[:lower:]')
  for other in $seen_names; do
    if [ "$(printf '%s' "$other" | tr '[:upper:]' '[:lower:]')" = "$lower" ] && [ "$other" != "$name" ]; then
      printf 'unlock: the staged file %s would be the same file as %s on a case-insensitive file system (macOS); use names that differ by more than letter case\n' "$name" "$other" >&2
      exit 1
    fi
  done
  seen_names="$seen_names $name"
done

umask 077
require_lock
mkdir -p "$stage_dir"
chmod 0700 "$stage_dir"
run_dir=$(claim_run_dir) || { printf 'unlock: could not create a staging directory under %s\n' "$stage_dir" >&2; exit 1; }

# Copies a value read from the Keychain into this run's staging. The value goes
# through a shell variable and `printf` (a builtin), never an argument.
stage_keychain() { # service item file
  local value
  require_lock
  if ! kc_exists "$2"; then
    printf 'unlock: the macOS Keychain (service %s) has no item %s; run "make init" for a startup secret, or add the item with the command the web UI shows\n' "$kc_service" "$2" >&2
    exit 1
  fi
  if ! value=$(kc_read "$2" 2>/dev/null) || [ -z "$value" ]; then
    printf 'unlock: could not read the Keychain item %s (service %s): it is empty, or the Keychain is locked or access was denied\n' "$2" "$kc_service" >&2
    exit 1
  fi
  mkdir -p "$run_dir/$1"
  chmod 0700 "$run_dir/$1"
  printf '%s\n' "$value" >"$run_dir/$1/$3"
  value=
  chmod 0600 "$run_dir/$1/$3"
}

stage_file() { # service name
  local src=$store_dir/$2
  # A staged sealing key belongs to a rotation in progress, under any provider:
  # it is never delivered, whatever named it.
  case $(printf '%s' "$2" | tr '[:upper:]' '[:lower:]') in
    "$sealing_key_name.next" | "keychain.$sealing_key_name.next")
      printf 'unlock: refusing to deliver %s, the staged key of an interrupted rotation; run "make init" to settle it\n' "$2" >&2
      exit 1 ;;
  esac
  case $2 in
    keychain.*) stage_keychain "$1" "${2#keychain.}" "$2"; return ;;
  esac
  if [ "$provider" = keychain ]; then
    case " $all_secret_names $sealing_key_name " in *" $2 "*) stage_keychain "$1" "$2" "$2"; return ;; esac
  fi
  require_lock
  # A store file that is a symlink (or anything but a regular file) could
  # point at another service's secret, e.g. a worker file aliasing the
  # superuser password; refuse it without following it.
  if [ -L "$src" ] || { [ -e "$src" ] && [ ! -f "$src" ]; }; then
    printf 'unlock: secret file %s in %s is a symlink or not a regular file; replace it with a regular file\n' "$2" "$store_dir" >&2
    exit 1
  fi
  if [ ! -s "$src" ]; then
    printf 'unlock: secret file %s is missing or empty in %s; run "make init" (or restore it)\n' "$2" "$store_dir" >&2
    exit 1
  fi
  mkdir -p "$run_dir/$1"
  chmod 0700 "$run_dir/$1"
  cp "$src" "$run_dir/$1/$2"
  chmod 0600 "$run_dir/$1/$2"
}

for service in web worker migrate postgres; do
  for name in $(service_files "$service"); do
    stage_file "$service" "$name"
  done
done
for name in $worker_refs; do
  stage_file worker "$name"
done

# ── 2. Start and push ─────────────────────────────────────────────────────

container_of() { compose ps -aq "$1" 2>/dev/null | head -n 1; }

state_of() { # container -> "running", "exited:0", ...
  docker inspect -f '{{.State.Status}}:{{.State.ExitCode}}' "$1" 2>/dev/null || echo missing:0
}

fail() {
  printf 'unlock: %s\n' "$1" >&2
  compose ps -a >&2 || true
  # Logs go through redact: web logs the first-run setup token.
  for service in "${@:2}"; do
    compose logs --no-color --tail=15 "$service" 2>&1 | redact >&2 || true
  done
  exit 1
}

wait_for() { # description service command...  (polls until command succeeds)
  local what=$1 service=$2 deadline=$((SECONDS + timeout))
  shift 2
  until require_lock; "$@"; do
    [ "$SECONDS" -lt "$deadline" ] || fail "timed out waiting for $service: $what" "$service"
    sleep 1
  done
}

is_running() { [ "$(state_of "$(container_of "$1")")" = running:0 ]; }
# True once a first initialisation of the database has finished: the image logs
# this line when its init scripts are done and the real server is about to start.
postgres_initialised() {
  local log
  log=$(docker logs "$(container_of postgres)" 2>&1) || return 1
  [[ $log == *'PostgreSQL init process complete'* ]]
}
is_healthy() {
  [ "$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$(container_of "$1")" 2>/dev/null)" = healthy ]
}
migrate_done() { [ "$(state_of "$(container_of migrate)")" = exited:0 ]; }

# What a service says about its secrets, from its health endpoint: "locked"
# (503 with the body "locked": files wanted), "loaded" (any other answer: it has
# its secrets, whatever else is wrong) or "unknown" (not listening yet).
secret_state() { # service
  local out rc=0 args=(healthcheck)
  [ "$1" = worker ] && args+=(--worker)
  out=$(docker exec "$(container_of "$1")" /threattracker "${args[@]}" 2>&1) || rc=$?
  if [ "$rc" -eq 0 ]; then
    echo loaded
  elif [[ $out == *' returned 503 '*': locked' ]]; then
    echo locked
  elif [[ $out == *' returned '* ]]; then
    echo loaded
  else
    echo unknown
  fi
}
state_known() { [ "$(secret_state "$1")" != unknown ]; }

# Pushing to a service that already loaded its secrets would only leave a
# second password copy in its volume: the loader runs once. Web and worker say
# which they are; migrate is a one-shot job this script has just (re)started,
# so it is always locked; postgres reads its files only while initialising an
# empty data directory.
needs_files() { # service
  case $1 in
    web | worker) [ "$(secret_state "$1")" = locked ] ;;
    postgres) ! docker exec "$(container_of postgres)" test -s /var/lib/postgresql/data/PG_VERSION 2>/dev/null ;;
    *) return 0 ;;
  esac
}

push() { # service uid
  local service=$1 uid=$2 files
  wait_for 'container to be running' "$service" is_running "$service"
  case $service in
    web | worker) wait_for 'to say whether it is locked' "$service" state_known "$service" ;;
  esac
  if ! needs_files "$service"; then
    return 0
  fi
  files=()
  for name in "$run_dir/$service"/*; do files+=("$(basename -- "$name")"); done
  require_lock
  delivered+=("$service:$uid")
  (cd "$run_dir/$service" && tar_owner "$uid" "${files[@]}") |
    docker cp - "$(container_of "$service"):/run/secrets/" ||
    fail "could not deliver secrets to $service" "$service"
  printf 'unlock: delivered to %s: %s\n' "$service" "${files[*]}"
}

# Published images: only a release version that matches this checkout. The last
# thing before the first service starts.
require_lock
"$repo_root/scripts/check-release.sh"

compose up -d --no-deps postgres egress-proxy
push postgres 70
wait_for 'postgres to be healthy' postgres is_healthy postgres

# migrate is a one-shot job: start it (it waits, locked), give it its password,
# and wait for it to finish before web and worker depend on the schema.
compose up -d --no-deps migrate
push migrate 65532
wait_for 'migrations to finish' migrate migrate_done

compose up -d --no-deps web worker
push web 65532
push worker 65532

# ── 3. Wait for "loaded" ──────────────────────────────────────────────────

for service in web worker postgres egress-proxy; do
  wait_for 'to load its secrets and become healthy' "$service" is_healthy "$service"
done

# web, worker and migrate delete their files once loaded. Postgres reads its own
# only while initialising, so remove them from its RAM volume now.
require_lock
docker exec "$(container_of postgres)" sh -c 'rm -f /run/secrets/*'

# ── 4. Delete (also by the trap on any failure above) ─────────────────────

require_lock
clear_own_stage
printf 'unlock: all services loaded their secrets; ./run/secrets deleted\n'
