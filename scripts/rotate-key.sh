#!/usr/bin/env bash
# ThreatTracker rotate-key: replace the value sealing key and re-seal every
# sealed value in the config (design §4.7). Run by `make rotate-key`.
#
# Rotation runs only while the web service is stopped. A paste in the UI is
# written by the web container, which shares no lock with a process on the host
# (the lock file is not mounted into it), so a paste landing during a rotation
# could be lost or leave the key and the config apart. Instead of a lock across
# the container boundary, this script:
#
#  1. takes the host lock (the one unlock.sh and init.sh use);
#  2. finds out whether web is running, and stops it if it is. It fails closed:
#     if docker is missing, or docker cannot say what state web is in, nothing
#     is changed and it refuses (a web it cannot see may still be serving). It
#     rotates without stopping anything only when the stack is verifiably down;
#  3. runs `threattracker secret rotate-key --web-stopped` (the flag only this
#     script passes; the CLI refuses a rotation without it);
#  4. starts web again (it comes back locked) and lets go of the lock;
#  5. runs unlock.sh, which delivers web's database password and the new key to
#     the worker. unlock.sh takes the lock itself, so it is run only after step
#     4 released it.
#
# Whatever ends the script after web was (or is about to be) stopped, including
# Ctrl-C, the trap checks that web is running and starts it again if it is not.
#
# With the macOS Keychain provider the sealing key lives in the Keychain, which
# only this host can reach, so step 3 runs here and talks to `security` (see
# internal/secrets/keychain.go): stage the new key as a second item, commit the
# config, then copy the staged item over the current one and delete it. Step 5
# (unlock) reads the new key from the Keychain on this host and delivers it.
#
# Honours COMPOSE_PROJECT_NAME and COMPOSE_FILE like docker compose does.

set -euo pipefail

# shellcheck source=secrets-common.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/secrets-common.sh"

holds_lock=0
lock_file=$(dirname -- "$stage_dir")/.unlock.lock
lock_timeout=${TT_UNLOCK_TIMEOUT:-180}

tt() {
  if [ -n "$tt_cli_override" ]; then # scripts/keychain-e2e.sh only (needs TT_E2E_HARNESS=1): its e2e-tagged build
    "$tt_cli_override" "$@"
  elif [ -x "$repo_root/bin/threattracker" ]; then
    "$repo_root/bin/threattracker" "$@"
  else
    (cd "$repo_root" && go run ./cmd/threattracker "$@")
  fi
}

# restore_web_pending is set before web is stopped and cleared only once web is
# seen running again: the EXIT trap acts on it whatever interrupted the script.
restore_web_pending=0
stack_was_up=0
compose() { docker compose "$@"; }
# Prints web's container state (running, restarting, paused, exited, created,
# dead...), "absent" when compose answered and the project has no web container,
# or "unknown" when it could not find out (compose ps or docker inspect failed).
web_state() {
  local ids id state
  ids=$(compose ps -aq web 2>/dev/null) || { echo unknown; return; }
  id=$(printf '%s\n' "$ids" | head -n 1)
  [ -n "$id" ] || { echo absent; return; }
  state=$(docker inspect -f '{{.State.Status}}' "$id" 2>/dev/null) || { echo unknown; return; }
  echo "${state:-unknown}"
}
state_is_down() { case $1 in exited | created | dead | absent) return 0 ;; *) return 1 ;; esac; }

# Starts web again and checks that it runs; one retry. Clears the pending flag
# only when web was seen running.
restore_web() {
  local try
  for try in 1 2; do
    compose up -d --no-deps web >/dev/null 2>&1 || true
    if [ "$(web_state)" = running ]; then
      restore_web_pending=0
      return 0
    fi
    [ "$try" -eq 2 ] || sleep 1
  done
  return 1
}

# Whatever happens once web may have been stopped, it is started again (after a
# check that it is not already running), and the lock is let go. A rotation that
# failed leaves web up (locked) and says so. A signal during this cleanup is
# ignored so it cannot stop the restart halfway.
# shellcheck disable=SC2329 # called by the EXIT trap
cleanup() {
  local status=$?
  trap - EXIT
  trap '' INT TERM
  if [ "$restore_web_pending" -eq 1 ] && ! restore_web; then
    printf 'rotate-key: web is NOT running and could not be started again; run "make up" to start it\n' >&2
    [ "$status" -ne 0 ] || status=1
  fi
  if [ "$holds_lock" -eq 1 ]; then
    release_lock
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

provider=$(config_provider)
if provider_not_ready "$provider" rotate-key; then
  exit 2
fi

acquire_lock
export TT_UNLOCK_LOCK_FILE="$lock_file" TT_UNLOCK_LOCK_TOKEN="$lock_token"

if ! command -v docker >/dev/null 2>&1; then
  printf 'rotate-key: refused: docker is not on PATH, so it cannot be checked that web is stopped, and a paste in the web UI could race the rotation. Install docker (or put it on PATH), or stop the stack yourself and run "threattracker secret rotate-key --web-stopped". Nothing was changed.\n' >&2
  exit 1
fi

# rotate-key starts web again afterwards, so the same rule as unlock applies to
# published images. Refuse now, before anything is stopped.
if ! "$repo_root/scripts/check-release.sh"; then
  printf 'rotate-key: refused. Nothing was changed.\n' >&2
  exit 1
fi
cd "$repo_root"
if [ -z "${TT_BIND_ADDR:-}" ] || [ -z "${TT_PORT:-}" ]; then
  bind=$("$repo_root/scripts/read-bind.sh")
  TT_BIND_ADDR=${bind% *}
  TT_PORT=${bind#* }
fi
export TT_BIND_ADDR TT_PORT
web_now=$(web_state)
if ! running_services=$(compose ps -q --status running 2>/dev/null) || [ "$web_now" = unknown ]; then
  printf 'rotate-key: refused: could not find out whether web is running (docker compose or docker inspect failed), and a web that is still serving could race the rotation. Fix docker, or stop the stack, then run this again. Nothing was changed.\n' >&2
  exit 1
fi
[ -z "$running_services" ] || stack_was_up=1
if ! state_is_down "$web_now"; then
  # Responsible for restarting web from before it is stopped: an interrupt that
  # lands after the stop took effect but before the command returned must not
  # leave web down.
  restore_web_pending=1
  printf 'rotate-key: stopping web while the key is replaced (the web UI is unavailable for a moment)\n'
  compose stop web >/dev/null || {
    printf 'rotate-key: "docker compose stop web" failed; nothing was changed\n' >&2
    exit 1
  }
  web_now=$(web_state)
  if ! state_is_down "$web_now"; then
    printf 'rotate-key: web is still running or could not be checked after "docker compose stop web" (%s); nothing was changed\n' "$web_now" >&2
    exit 1
  fi
fi

rc=0
TT_SECRETS_STORE="$store_dir" tt secret rotate-key --web-stopped --file "$config_file" || rc=$?

# If web cannot be started the pending flag stays set: the EXIT trap tries again
# and says so.
if [ "$restore_web_pending" -eq 1 ] && ! restore_web; then
  rc=1
fi
release_lock

# The worker notices the new key in the config a moment after the save and then
# locks itself; unlock pushes files only to a service that says it is locked, so
# wait for that first (it never changes anything, and gives up after the timeout).
worker_locked() {
  local id out
  id=$(compose ps -aq worker 2>/dev/null | head -n 1)
  [ -n "$id" ] || return 1
  out=$(docker exec "$id" /threattracker healthcheck --worker 2>&1) && return 1
  [[ $out == *' returned 503 '*': locked'* ]]
}
if [ "$rc" -eq 0 ] && [ -n "$(compose ps -q --status running worker 2>/dev/null)" ]; then
  deadline=$((SECONDS + ${TT_UNLOCK_TIMEOUT:-180}))
  until worker_locked; do
    if [ "$SECONDS" -ge "$deadline" ]; then
      printf 'rotate-key: the worker did not lock itself after the rotation; running unlock anyway (run "make unlock" again if it still has the old key)\n' >&2
      break
    fi
    sleep 1
  done
fi

# Web is back up but locked, and the worker holds the old key: unlock delivers
# web's database password and the new key. Only when the stack was up.
if [ "$restore_web_pending" -eq 1 ]; then
  exit 1 # web is down; the EXIT trap retries the start and reports
elif [ "$stack_was_up" -eq 1 ]; then
  unset TT_UNLOCK_LOCK_TOKEN
  "$repo_root/scripts/unlock.sh" || rc=$?
elif [ "$rc" -eq 0 ]; then
  printf 'rotate-key: the stack is not running; the new key is delivered by "make up"\n'
fi
exit "$rc"
