# shellcheck shell=bash disable=SC2034,SC2154
# Shared by scripts/init.sh and scripts/unlock.sh (sourced, not run).
#
# The startup secrets for the `file` and `sealed` providers live in ./secrets
# (the store); for `keychain` they are items in the macOS Keychain (see the
# Keychain section below). `make unlock` stages per-service copies in
# ./run/secrets/<service>/, pushes them into the running containers and deletes
# the staged copies.

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=redact.sh
. "$repo_root/scripts/redact.sh"
store_dir=${TT_SECRETS_STORE:-$repo_root/secrets}
stage_dir=${TT_SECRETS_STAGE:-$repo_root/run/secrets}
config_file=${TT_CONFIG:-$repo_root/config/threattracker.yaml}

# The worker's sealing private key (design §4.7, "Encryption used for sealed
# values"). Only the worker is ever given it: web seals with the public key
# alone, so even a compromised web container cannot open a sealed value.
sealing_key_name=worker_x25519.key

# Startup secret files and the service that owns each one (design §4.7).
# postgres also gets the three role passwords: deploy/postgres/initdb/10-roles.sh
# reads them on the first initialisation only.
service_files() {
  case $1 in
    web) echo db_tt_web_password ;;
    worker) echo "db_tt_worker_password $sealing_key_name" ;;
    migrate) echo db_tt_migrate_password ;;
    postgres) echo db_postgres_password db_tt_migrate_password db_tt_web_password db_tt_worker_password ;;
  esac
}
all_secret_names="db_postgres_password db_tt_migrate_password db_tt_web_password db_tt_worker_password"

# Startup secrets that belong to other services. The worker may not name them
# in a file:// reference (internal/config enforces the same list); its own
# password is the one exception. Its sealing key is reserved too: a file://
# reference to it would hand the private key to whatever integration uses that
# field as a credential. So is the staged key of a rotation in progress
# (worker_x25519.key.next).
reserved_for_worker="db_postgres_password db_tt_migrate_password db_tt_web_password $sealing_key_name $sealing_key_name.next"

# Compared case-insensitively: macOS file systems are, so DB_POSTGRES_PASSWORD
# in the store is the same file as db_postgres_password.
is_reserved_for_worker() {
  local name
  name=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
  case " $reserved_for_worker " in *" $name "*) return 0 ;; esac
  return 1
}

# Only one unlock runs at a time. The lock is a kernel advisory lock (flock)
# held by a small perl helper that watches this shell and exits, dropping the
# lock, as soon as the shell is gone however it died. The helper owns the lock's
# descriptor alone: a file descriptor held by this shell would be inherited by
# every child and forked subshell, and one still running after a SIGKILL (a hung
# docker call) would keep the lock. So there is never a stale lock to detect or
# remove. macOS has no flock(1); perl is on macOS and every Linux CI image. The
# lock file itself is never removed (removing it would let two runs lock two
# different files).
#
# Nothing here signals a recorded process id, and nothing trusts one: a pid can
# be reused. The helper watches this shell's pid (the only thing that can end it
# early) and a release marker file that release_lock creates; lock_valid asks
# the kernel instead, by trying to take the lock from a fresh open (it can only
# succeed when nobody holds it, i.e. the helper is gone).
#
# If the helper alone is killed the lock is gone while this shell lives on, and
# a second unlock can take it. Three things keep that from doing harm. (1) Each
# run stages into its own directory (claim_run_dir) and its cleanup removes only
# that one; nothing sweeps other runs' directories except sweep_stale, which
# deletes a directory only while holding that directory's own lock. (2) The
# helper writes a per-run token into the lock file once it holds the lock;
# require_lock confirms the lock is held and the token is still ours before
# every step that stages, delivers or scrubs, and stops the run with an error
# when not. (3) Neither depends on the main lock still being ours.
# Needs lock_file, lock_timeout and holds_lock (set to 1 on success).
lock_token=
lock_marker=
try_flock() {
  local out token
  token="$$.$RANDOM$RANDOM$RANDOM"
  out=$(perl -MFcntl=:flock -MPOSIX -MTime::HiRes=sleep -e '
    my ($owner, $file, $token, $marker) = @ARGV;
    open(my $fh, ">>", $file) or exit 2;
    unless (flock($fh, LOCK_EX | LOCK_NB)) { print "busy\n"; exit 1 }
    truncate($fh, 0); $fh->autoflush(1); print $fh $token;
    defined(my $kid = fork()) or exit 2;
    if ($kid) { print "locked\n"; exit 0 }
    POSIX::setsid();
    open(STDIN, "<", "/dev/null"); open(STDOUT, ">", "/dev/null"); open(STDERR, ">", "/dev/null");
    sleep(0.02) while kill(0, $owner) && !-e $marker;
    unlink($marker);
    exit 0;' "$$" "$lock_file" "$token" "$lock_file.release.$token" 2>/dev/null) || return 1
  [ "$out" = locked ] || return 1
  lock_token=$token
  lock_marker="$lock_file.release.$token"
}

# Prints "free" when nobody holds FILE's lock (the probe takes it for an
# instant), "held" when somebody does.
probe_flock() { # file
  perl -MFcntl=:flock -e 'open(my $fh, ">>", $ARGV[0]) or exit 2; print flock($fh, LOCK_EX | LOCK_NB) ? "free\n" : "held\n"' "$1" 2>/dev/null
}

# True while some process holds the lock and the lock file carries this run's
# token, which only the process that took the lock for this run can have written.
lock_valid() {
  [ "$holds_lock" -eq 1 ] &&
    [ "$(cat -- "$lock_file" 2>/dev/null)" = "$lock_token" ] &&
    [ "$(probe_flock "$lock_file")" = held ]
}

# Stops the run (its EXIT trap says why) the moment the lock is not ours.
require_lock() {
  lock_valid || exit 1
}

# What a run whose lock was lost tells the operator.
lock_lost_message() {
  printf 'unlock: lost the lock on %s (the process holding it died); stopped without touching staging that is not this run'"'"'s own\n' "$lock_file" >&2
}

acquire_lock() {
  local deadline=$((SECONDS + lock_timeout)) told=0 quick=0
  command -v perl >/dev/null 2>&1 || { printf 'unlock: perl is needed to lock against a second unlock, and is not on PATH\n' >&2; exit 1; }
  mkdir -p "$(dirname -- "$lock_file")"
  (umask 077 && : >>"$lock_file") || { printf 'unlock: cannot create the lock file %s\n' "$lock_file" >&2; exit 1; }
  until try_flock; do
    # A holder that was just killed lets go within a few milliseconds: retry
    # briefly before telling anyone to wait.
    if [ "$quick" -lt 10 ]; then
      quick=$((quick + 1))
      sleep 0.05
      continue
    fi
    if [ "$told" -eq 0 ]; then
      printf 'unlock: another unlock is running; waiting for it\n' >&2
      told=1
    fi
    if [ "$SECONDS" -ge "$deadline" ]; then
      printf 'unlock: gave up waiting for the unlock that holds %s\n' "$lock_file" >&2
      exit 1
    fi
    sleep 1
  done
  holds_lock=1
}

# Lets the helper go without signalling anything: it exits when the marker
# appears. Waits (briefly) until the kernel shows the lock free, but only while
# the lock file still carries our token; once it carries someone else's the lock
# was lost and is theirs, and nothing of ours is waited for or touched.
release_lock() {
  local i
  (umask 077 && : >"$lock_marker") 2>/dev/null
  for i in $(seq 1 200); do
    [ "$(cat -- "$lock_file" 2>/dev/null)" = "$lock_token" ] || break
    [ "$(probe_flock "$lock_file")" = held ] || break
    sleep 0.01
  done
  rm -f -- "$lock_marker"
  holds_lock=0
}

# Creates this run's private staging directory under $stage_dir and prints its
# path. A perl process makes it as .new.XXXXXX, opens .owner inside it, takes an
# exclusive flock on that file and only then renames the directory to
# .run.XXXXXX, so a .run.* directory never exists without a locked .owner. The
# process stays behind holding that lock until this shell is gone or the .owner
# file is deleted (clear_own_stage deletes the directory), and does not touch the
# descriptor otherwise: like the main lock, it must not be inherited by children.
claim_run_dir() {
  perl -MFcntl=:flock -MPOSIX -MFile::Path=make_path -MTime::HiRes=sleep -e '
    my ($owner, $stage) = @ARGV;
    my @chars = ("a" .. "z", "A" .. "Z", 0 .. 9);
    for (1 .. 20) {
      my $id = join("", map { $chars[rand @chars] } 1 .. 6);
      my ($new, $run) = ("$stage/.new.$id", "$stage/.run.$id");
      make_path($stage, { mode => 0700 });
      mkdir($new, 0700) or next;
      open(my $fh, ">", "$new/.owner") or next;
      flock($fh, LOCK_EX | LOCK_NB) or next;
      rename($new, $run) or next;
      defined(my $kid = fork()) or exit 2;
      if ($kid) { print "$run\n"; exit 0 }
      POSIX::setsid();
      open(STDIN, "<", "/dev/null"); open(STDOUT, ">", "/dev/null"); open(STDERR, ">", "/dev/null");
      sleep(0.02) while kill(0, $owner) && -e "$run/.owner";
      exit 0;
    }
    exit 1;' "$$" "$stage_dir" 2>/dev/null
}

# Removes what crashed runs left under $stage_dir: .run.* directories (and a
# .new.* one, if a run died inside claim_run_dir). A directory is removed only
# while this process holds an exclusive lock on its .owner file, which a live
# run's helper holds for the whole run, so a live run's directory is never
# touched, whatever has happened to anyone's main lock: there is no check
# followed by a delete, the delete happens under the lock. A directory without
# .owner is from before the helper could have created it (claim_run_dir creates
# .owner before the directory gets its .run.* name, so a live run never has
# that); it is removed only when more than ten minutes old.
# Files directly in $stage_dir are the old flat layout and are never touched.
sweep_stale() {
  perl -MFcntl=:flock,O_RDONLY,O_NOFOLLOW -MFile::Path=remove_tree -e '
    my ($stage) = @ARGV;
    opendir(my $dh, $stage) or exit 0;
    my $removed = 0;
    for my $name (sort readdir($dh)) {
      next unless $name =~ /^\.(?:run|new)\./;
      my $d = "$stage/$name";
      next if -l $d || !-d $d;
      my $fh;
      if (sysopen($fh, "$d/.owner", O_RDONLY | O_NOFOLLOW)) {
        next unless flock($fh, LOCK_EX | LOCK_NB);
      } elsif ($!{ENOENT}) {
        next unless time - (stat($d))[9] > 600;
      } else {
        next;
      }
      remove_tree($d, { error => \my $err });
      if (@$err) { print STDERR "unlock: could not remove all of $name\n" } else { $removed++ }
    }
    print STDERR "unlock: removed $removed staging director" . ($removed == 1 ? "y" : "ies") . " a crashed run left\n" if $removed;
    exit 0;' "$stage_dir" || printf 'unlock: could not sweep stale staging in %s\n' "$stage_dir" >&2
}

# Adopt the old flat ./run/secrets/<name> files (the layout scripts/dev-secrets.sh
# wrote) into the store. A Postgres volume initialised with those passwords
# rejects new ones, so they must not be lost. Sets legacy_found, adopted and
# legacy_unsafe: a legacy file is removed only once the store holds a
# byte-identical copy; a store file that differs is left alone and counted in
# legacy_unsafe, and so is the legacy copy.
adopt_legacy() {
  legacy_found=0 adopted=0 legacy_unsafe=0
  local name src dst
  for name in $all_secret_names; do
    src=$stage_dir/$name
    [ -f "$src" ] && [ ! -L "$src" ] || continue
    legacy_found=$((legacy_found + 1))
    dst=$store_dir/$name
    if [ ! -s "$dst" ]; then
      [ -s "$src" ] || continue
      mkdir -p "$store_dir"
      chmod 0700 "$store_dir"
      (umask 077 && cp "$src" "$dst") || { legacy_unsafe=$((legacy_unsafe + 1)); continue; }
      chmod 0600 "$dst"
      adopted=$((adopted + 1))
    fi
    if cmp -s "$src" "$dst"; then
      rm -f "$src"
    else
      legacy_unsafe=$((legacy_unsafe + 1))
    fi
  done
}

# Print the value of secrets.provider (default keychain, as in the example
# config), also when there is no config file. On a system without the Keychain
# that default is refused by provider_not_ready with a message that says what to
# choose instead, so an absent setting never silently picks a weaker store. Pure
# awk, so it works before anything is built.
config_provider() {
  [ -f "$config_file" ] || { echo keychain; return; }
  awk '
    { sub(/\r$/, "") }
    /^[[:space:]]*(#|$)/ { next }
    # Flow style, which `threattracker config set` writes into a file with no
    # secrets: block yet: secrets: {provider: file}
    /^secrets:[[:space:]]*\{/ {
      if (match($0, /provider:[[:space:]]*[^,}[:space:]]+/)) {
        v = substr($0, RSTART, RLENGTH)
        sub(/^provider:[[:space:]]*/, "", v)
        gsub(/^["\047]|["\047]$/, "", v)
        print v; found = 1; exit
      }
      next
    }
    /^[^[:space:]]/ { in_secrets = ($0 ~ /^secrets:[[:space:]]*(#.*)?$/); next }
    in_secrets && /^[[:space:]]+provider:/ {
      v = $0
      sub(/^[[:space:]]+provider:[[:space:]]*/, "", v)
      sub(/[[:space:]]+#.*$/, "", v)
      gsub(/^["\047]|["\047]$/, "", v)
      print v; found = 1; exit
    }
    END { if (!found) print "keychain" }
  ' "$config_file"
}

# Print the names of the file:///run/secrets/NAME references the config uses,
# one per line. Comments are skipped.
config_file_refs() {
  [ -f "$config_file" ] || return 0
  awk '{ sub(/\r$/, ""); sub(/(^|[[:space:]])#.*$/, ""); print }' "$config_file" |
    grep -o 'file:///run/secrets/[A-Za-z0-9][A-Za-z0-9._-]*' | sed 's|^file:///run/secrets/||' | sort -u || true
}

# Says why a provider cannot be used, and returns 0, or returns 1 when it can.
# `file`, `sealed` and `keychain` (on macOS) are implemented; 1Password arrives
# in a later card. `sealed` keeps its startup secrets and the sealing key in
# ./secrets, exactly as `file` does (design §4.7).
provider_not_ready() {
  case $1 in
    file | sealed) return 1 ;;
    keychain)
      keychain_available && return 1
      printf '%s: provider "keychain" needs macOS and its security tool, and this system is %s; run "make init" and choose the encrypted-in-config or plain-files option\n' "$2" "$(keychain_os)" >&2
      ;;
    onepassword) printf '%s: provider "onepassword" is not implemented yet (card 3/6)\n' "$2" >&2 ;;
    aws-sm) printf '%s: AWS Secrets Manager is not supported; use keychain, onepassword, sealed or file\n' "$2" >&2 ;;
    *) printf '%s: unknown secrets.provider "%s"\n' "$2" "$1" >&2 ;;
  esac
  return 0
}

# ── macOS Keychain (provider keychain; design §4.7) ──────────────────────────
#
# A secret is a generic-password item: service = secrets.keychain.service_prefix
# (default threattracker), account = the item name. The startup secrets use the
# same names as the files in ./secrets (db_postgres_password, ..., and
# worker_x25519.key); a keychain://<service>/<item> reference in the config uses
# its own item name.
#
# A secret never goes on a command line (`ps` would show it). Reads take it from
# `security find-generic-password -w` on standard output, and writes send the
# whole command to `security -i` on standard input; `printf` is a shell builtin,
# so the value is never in any process's arguments either.
#
# TT_KEYCHAIN_FILE (a keychain file), TT_KEYCHAIN_TEST_OS (a fake uname) and
# TT_CLI (another threattracker binary) are for scripts/keychain-e2e.sh only:
# they let the suite work in a throwaway keychain and prove the non-macOS
# refusal. They are honoured only when the suite's marker TT_E2E_HARNESS=1 is
# set as well, and every script that sees one of them says so on standard error
# (an inherited variable is ignored, with a warning, and never redirects where
# the secrets are kept).
harness_override() { # NAME: prints the variable's value when the harness marker allows it
  local name=$1 value=${!1:-}
  [ -n "$value" ] || return 0
  if [ "${TT_E2E_HARNESS:-}" = 1 ]; then
    printf 'warning: test-only override %s is active (TT_E2E_HARNESS=1); this is not a normal run\n' "$name" >&2
    printf '%s' "$value"
  else
    printf 'warning: ignoring %s: it is a test-only override and TT_E2E_HARNESS=1 is not set\n' "$name" >&2
  fi
}
keychain_file=$(harness_override TT_KEYCHAIN_FILE)
keychain_test_os=$(harness_override TT_KEYCHAIN_TEST_OS)
tt_cli_override=$(harness_override TT_CLI)

keychain_os() { printf '%s' "${keychain_test_os:-$(uname -s)}"; }
keychain_available() { [ "$(keychain_os)" = Darwin ] && command -v security >/dev/null 2>&1; }

# The Keychain service name: secrets.keychain.service_prefix, or threattracker.
# Pure awk over the config, block or flow style.
config_keychain_prefix() {
  local v=
  if [ -f "$config_file" ]; then
    v=$(awk '
      { sub(/\r$/, "") }
      /^[[:space:]]*(#|$)/ { next }
      /^[^[:space:]]/ { in_secrets = ($0 ~ /^secrets:/); if (!in_secrets) next }
      in_secrets && /service_prefix:/ {
        s = $0
        sub(/.*service_prefix:[[:space:]]*/, "", s)
        gsub(/^["\047]/, "", s)
        if (match(s, /^[^[:space:]#,}"\047]+/)) { print substr(s, RSTART, RLENGTH); exit }
      }' "$config_file")
  fi
  printf '%s' "${v:-threattracker}"
}

# A Keychain service name: letters, digits, dot, dash, underscore; at most 64
# characters (`security -i` reads fixed 4096-byte lines).
keychain_name_ok() { [[ ${#1} -le 64 && $1 =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; }

# A Keychain item name in a keychain:// reference: the same, lower case only (it
# is delivered as the file keychain.<item>, and macOS file systems are case
# insensitive, so Token and token would be one file). The startup items
# (db_*_password, worker_x25519.key) are lower case already.
keychain_item_ok() { [[ ${#1} -le 128 && $1 =~ ^[a-z0-9][a-z0-9._-]*$ ]]; }

# True when $1 starts with keychain. in any letter case (the prefix reserved for
# delivered Keychain values).
has_keychain_prefix() {
  local lower
  lower=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
  [[ $lower == keychain.* ]]
}

# `security -i` reads its commands line by line, so an argument with a newline,
# a carriage return or any other control character could become another
# command. kc_arg_ok is true for an argument with none (bash cannot hold NUL).
kc_arg_ok() { [[ $1 != *[[:cntrl:]]* ]]; }

# The keychain:// references in the config as "service/item", one per line.
config_keychain_refs() {
  [ -f "$config_file" ] || return 0
  awk '{ sub(/\r$/, ""); sub(/(^|[[:space:]])#.*$/, ""); print }' "$config_file" |
    grep -o 'keychain://[^[:space:]"'"'"',}]*' | sed 's|^keychain://||' | sort -u || true
}

# Sets kc_service, the Keychain service name every item here uses.
kc_setup() {
  kc_service=$(config_keychain_prefix)
  keychain_name_ok "$kc_service" || {
    printf 'secrets.keychain.service_prefix %s is not a valid name (letters, digits, dot, dash, underscore)\n' "$kc_service" >&2
    return 1
  }
}

# The keychain file, when the suite named one, goes last on every command.
kc_exists() { # item: 0 when the item is there
  security find-generic-password -s "$kc_service" -a "$1" ${keychain_file:+"$keychain_file"} >/dev/null 2>&1
}

# Prints the item's value. The caller captures it; it is never echoed to a terminal.
kc_read() { # item
  security find-generic-password -s "$kc_service" -a "$1" -w ${keychain_file:+"$keychain_file"}
}

kc_quote() { # one `security -i` argument
  local s=${1//\\/\\\\}
  printf '"%s"' "${s//\"/\\\"}"
}

# kc_write ITEM VALUE [update]: stores a value. Without "update" it refuses an
# item that already exists. The value is limited to characters that need no
# quoting (hex, base64 and the like), so nothing in it can change the command.
kc_write() {
  local item=$1 value=$2 flag='' out rc
  [ "${3:-}" = update ] && flag=' -U'
  if ! kc_arg_ok "$item" || ! kc_arg_ok "$value" || ! kc_arg_ok "$kc_service" || ! kc_arg_ok "$keychain_file"; then
    printf 'keychain: refusing an argument with a newline or other control character (item %s); nothing was written\n' "${item//[[:cntrl:]]/?}" >&2
    return 1
  fi
  if [[ ! $value =~ ^[A-Za-z0-9+/=._-]+$ ]]; then
    printf 'keychain: refusing to store a value with characters outside A-Za-z0-9+/=._- (item %s)\n' "$item" >&2
    return 1
  fi
  local cmd
  cmd="add-generic-password$flag -s $(kc_quote "$kc_service") -a $(kc_quote "$item") -w $value"
  [ -z "$keychain_file" ] || cmd="$cmd $(kc_quote "$keychain_file")"
  # `security -i` reads fixed 4096-byte lines and does not discard the rest of a
  # longer one, which it would then read as another command: refuse before it runs.
  if [ "${#cmd}" -gt 3072 ]; then
    cmd=
    printf 'keychain: refusing a command longer than 3072 bytes (item %s); nothing was written\n' "$item" >&2
    return 1
  fi
  rc=0
  out=$(printf '%s\n' "$cmd" | security -i 2>&1 >/dev/null) || rc=$?
  cmd=
  if [ "$rc" -ne 0 ]; then
    printf 'keychain: could not store item %s in service %s (security exited %s): %s\n' "$item" "$kc_service" "$rc" "${out//"$value"/[REDACTED]}" >&2
    return 1
  fi
}

# `tar` sets the owner of the pushed files; the daemon extracts them as root and
# keeps that owner. bsdtar (macOS) and GNU tar (Linux) spell the options
# differently, and bsdtar would otherwise add macOS extended attributes that
# the Linux extraction rejects.
if [[ $(tar --version 2>&1) == *'GNU tar'* ]]; then
  tar_owner() { tar --owner="$1" --group="$1" --numeric-owner -cf - -- "${@:2}"; }
else
  tar_owner() { COPYFILE_DISABLE=1 tar --uid "$1" --gid "$1" --uname '' --gname '' --no-xattrs -cf - -- "${@:2}"; }
fi
