#!/usr/bin/env bash
# ThreatTracker init: ask where secrets should live and create the startup
# secrets for that choice (design §4.7).
#
# The `keychain` (macOS), `file` and `sealed` providers are implemented. They
# generate the database role passwords and the worker's sealing keypair, put the
# sealing public key in the config, and record the provider in
# config/threattracker.yaml. `keychain` keeps the secrets as items in the macOS
# Keychain; `file` and `sealed` keep them in ./secrets (directory 0700, files
# 0600, git-ignored). Nothing is printed. Running it again keeps what exists.
# 1Password prints "not implemented yet" and exits 2 until its card lands.
#
# Non-interactive: TT_SECRETS_PROVIDER=keychain|onepassword|sealed|file skips the
# prompt. Anything else exits 2. (AWS Secrets Manager is not supported.)

set -euo pipefail

# shellcheck source=secrets-common.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/secrets-common.sh"

provider_name=
provider_value=

resolve_provider() {
  case $1 in
    1|keychain)                provider_name='macOS Keychain';             provider_value=keychain ;;
    2|onepassword|1password)   provider_name='1Password';                  provider_value=onepassword ;;
    3|sealed)                  provider_name='Encrypted in the config file'; provider_value=sealed ;;
    4|file)                    provider_name='Plain files in ./secrets';   provider_value='file' ;;
    *) return 1 ;;
  esac
}

valid_values='keychain, onepassword, sealed, file'

if [ -n "${TT_SECRETS_PROVIDER:-}" ]; then
  if [ "$TT_SECRETS_PROVIDER" = aws-sm ]; then
    printf 'init: AWS Secrets Manager is not supported (expected one of: %s)\n' "$valid_values" >&2
    exit 2
  fi
  if ! resolve_provider "$TT_SECRETS_PROVIDER"; then
    printf 'init: invalid TT_SECRETS_PROVIDER=%s (expected one of: %s)\n' \
      "$TT_SECRETS_PROVIDER" "$valid_values" >&2
    exit 2
  fi
elif [ ! -t 0 ]; then
  printf 'init: no terminal to ask on; set TT_SECRETS_PROVIDER to one of: %s\n' \
    "$valid_values" >&2
  exit 2
else
  default=3
  if keychain_available; then
    default=1
  fi
  printf 'Where should ThreatTracker keep secrets?\n'
  printf '  1) macOS Keychain       (default on macOS; this Mac only)\n'
  printf '  2) 1Password            (needs the op CLI and a service account; not implemented yet)\n'
  printf '  3) Encrypted in the config file\n'
  printf '  4) Plain files in ./secrets (least secure; for testing)\n'

  while :; do
    printf 'Choice [%s]: ' "$default"
    if ! read -r choice; then
      choice=$default
    fi
    choice=${choice:-$default}
    if resolve_provider "$choice"; then
      break
    fi
    printf 'Please enter 1-4.\n' >&2
  done
fi

printf '\nSelected: %s\n\n' "$provider_name"
if provider_not_ready "$provider_value" init; then
  exit 2
fi

# A fresh clone has no built front end, and web/embed.go does not compile without
# web/dist. The host CLI serves no pages, so an empty placeholder is enough
# (web/dist is git-ignored and `make web` replaces it).
if [ ! -e "$repo_root/web/dist" ]; then
  mkdir -p "$repo_root/web/dist"
  : >"$repo_root/web/dist/placeholder"
fi

# Run the threattracker CLI: the built binary when there is one, otherwise from
# source (the same rule the Makefile's config targets use).
tt() {
  if [ -n "$tt_cli_override" ]; then # scripts/keychain-e2e.sh only (needs TT_E2E_HARNESS=1): its e2e-tagged build
    "$tt_cli_override" "$@"
  elif [ -x "$repo_root/bin/threattracker" ]; then
    "$repo_root/bin/threattracker" "$@"
  else
    (cd "$repo_root" && go run ./cmd/threattracker "$@")
  fi
}

# One lock for everything that changes the secrets store or the key in the
# config: the unlock, a key rotation and this init exclude each other (the same
# ./run/.unlock.lock unlock.sh holds, a kernel flock dropped whenever the shell
# ends). The CLI it starts is told the token so it does not wait on its parent.
holds_lock=0
lock_file=$(dirname -- "$stage_dir")/.unlock.lock
lock_timeout=${TT_UNLOCK_TIMEOUT:-180}
acquire_lock
trap 'if [ "$holds_lock" -eq 1 ]; then release_lock; fi' EXIT
export TT_UNLOCK_LOCK_FILE="$lock_file" TT_UNLOCK_LOCK_TOKEN="$lock_token"

umask 077

# The services run as uid 65532, not as the host user, so on native Linux the
# config must be world-readable: it holds only references and sealed values,
# never a plain secret (design §4.7), and init's umask 077 would otherwise leave
# it 0600. Its directory stays as the checkout made it (0755): the services can
# read it but cannot save UI changes there (see config/README.md).
if [ ! -f "$config_file" ]; then
  (umask 022 && mkdir -p "$(dirname -- "$config_file")")
  cp "$repo_root/config/threattracker.example.yaml" "$config_file"
fi
chmod 0644 "$config_file"

if [ "$provider_value" = keychain ]; then
  kc_setup
  # An interrupted `make rotate-key` is settled first, before any retained file
  # is compared with the Keychain: after the rotation made the new key current,
  # the old key file left in ./secrets differs from it for good, and must not
  # keep init from finishing the rotation (unlock refuses while it is pending).
  if kc_exists "$sealing_key_name.next" && [ "$(config_provider)" = keychain ]; then
    tt secret settle --file "$config_file" >/dev/null || {
      printf 'init: could not settle the interrupted key rotation (see above); nothing else was changed\n' >&2
      exit 1
    }
  fi
  # A Keychain item and a ./secrets file for the same secret that differ: do not
  # guess which one is right (the database was initialised with one of them), so
  # stop before anything is written. Values are compared inside the shell, never
  # printed or put on a command line.
  conflicts=
  # The sealing key is not compared here: once the Keychain has it, it is the
  # one the config's public key names (`secret init` below refuses a key that
  # does not match), and the old copy a file import or a rotation left in
  # ./secrets is expected to differ from it. A password has no such proof, so
  # a difference there stops init.
  for name in $all_secret_names; do
    src=$store_dir/$name
    if [ -f "$src" ] && [ ! -L "$src" ] && [ -s "$src" ] && kc_exists "$name"; then
      file_value=$(tr -d '\r\n' <"$src")
      item_value=$(kc_read "$name" 2>/dev/null) || item_value=
      [ "$file_value" = "$item_value" ] || conflicts="$conflicts $name"
      file_value=""
      item_value=""
    fi
  done
  if [ -n "$conflicts" ]; then
    printf 'init: the macOS Keychain (service %s) and ./secrets hold different values for:%s\nNo secret was changed. If the Keychain item is the right one, delete that file from ./secrets; if the file is the right one (an existing database or key uses it), delete the Keychain item (security delete-generic-password -s %s -a <name>); then run "make init" again.\n' "$kc_service" "$conflicts" "$kc_service" >&2
    exit 1
  fi
  # Items that exist are kept. A missing one is taken from ./secrets when that
  # holds it (a stack started with the file provider has a Postgres volume that
  # already uses those passwords, and a new one would be rejected), and
  # otherwise generated. Each value goes to `security -i` on standard input
  # (kc_write), never onto a command line.
  generated=0 kept=0 imported=0
  for name in $all_secret_names; do
    if kc_exists "$name"; then
      kept=$((kept + 1))
    elif [ -f "$store_dir/$name" ] && [ ! -L "$store_dir/$name" ] && [ -s "$store_dir/$name" ]; then
      value=$(tr -d '\r\n' <"$store_dir/$name")
      kc_write "$name" "$value" || exit 1
      value=
      imported=$((imported + 1))
    else
      value=$(openssl rand -hex 24)
      kc_write "$name" "$value" || exit 1
      value=
      generated=$((generated + 1))
    fi
  done
  # The same for the sealing private key: `secret init` below keeps it, and
  # refuses to make a new one when the config holds sealed values.
  key_src=$store_dir/$sealing_key_name
  if ! kc_exists "$sealing_key_name" && [ -f "$key_src" ] && [ ! -L "$key_src" ] && [ -s "$key_src" ]; then
    value=$(tr -d '\r\n' <"$key_src")
    kc_write "$sealing_key_name" "$value" || exit 1
    value=
    imported=$((imported + 1))
  fi
  tt config set secrets.provider "$provider_value" --file "$config_file"
  sealing=$(tt secret init --file "$config_file") || {
    printf 'init: could not set up the sealing key\n' >&2
    exit 1
  }
  printf 'Startup secrets in the macOS Keychain (service %s): %s created, %s kept, %s imported from ./secrets (left there; delete them yourself once you have checked).\n' \
    "$kc_service" "$generated" "$kept" "$imported"
  printf '%s\n' "$sealing"
  printf 'Config: secrets.provider is "%s". Run "make up" next.\n' "$provider_value"
  exit 0
fi

mkdir -p "$store_dir"
chmod 0700 "$store_dir"

# A stack started before this card kept its passwords in ./run/secrets, and
# its Postgres volume was initialised with them. Adopt them rather than
# generate new ones that the existing database would reject.
adopt_legacy
generated=0 kept=0
for name in $all_secret_names; do
  dst=$store_dir/$name
  if [ -s "$dst" ]; then
    kept=$((kept + 1))
  else
    openssl rand -hex 24 >"$dst"
    generated=$((generated + 1))
  fi
  chmod 0600 "$dst"
done
# adopt_legacy counted the adopted files as present; report them separately.
kept=$((kept - adopted))
rmdir "$stage_dir" 2>/dev/null || true
if [ "$legacy_unsafe" -gt 0 ]; then
  printf 'init: %s old ./run/secrets file(s) differ from ./secrets and were left in place; compare them before deleting\n' "$legacy_unsafe" >&2
fi

tt config set secrets.provider "$provider_value" --file "$config_file"

# The worker's X25519 sealing keypair: the private key goes to ./secrets
# (mode 0600, never printed), the public key into the config. An existing key
# is kept, and a rotation that was interrupted is finished or abandoned here.
sealing=$(TT_SECRETS_STORE="$store_dir" tt secret init --file "$config_file") || {
  printf 'init: could not set up the sealing key\n' >&2
  exit 1
}

printf 'Startup secrets in ./secrets: %s created, %s kept, %s adopted from the old ./run/secrets.\n' \
  "$generated" "$kept" "$adopted"
printf '%s\n' "$sealing"
printf 'Config: secrets.provider is "%s". Run "make up" next.\n' "$provider_value"
