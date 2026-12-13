#!/usr/bin/env bash
# ThreatTracker init: ask where secrets should live and create the startup
# secrets for that choice (design §4.7).
#
# The `file` and `sealed` providers are implemented: they generate the database
# role passwords and the worker's sealing keypair into ./secrets (directory
# 0700, files 0600, git-ignored; nothing is printed), put the sealing public key
# in the config, and record the provider in config/threattracker.yaml.
# Running it again keeps what exists. The other providers print
# "not implemented yet" and exit 2 until their cards land.
#
# Non-interactive: TT_SECRETS_PROVIDER=onepassword|keychain|aws-sm|sealed|file
# skips the prompt. Anything else exits 2.

set -euo pipefail

# shellcheck source=secrets-common.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/secrets-common.sh"

provider_name=
provider_value=

resolve_provider() {
  case $1 in
    1|onepassword|1password) provider_name='1Password';             provider_value=onepassword ;;
    2|keychain)    provider_name='macOS Keychain';        provider_value=keychain ;;
    3|aws-sm)      provider_name='AWS Secrets Manager';  provider_value=aws-sm ;;
    4|sealed)      provider_name='Encrypted in the config file'; provider_value=sealed ;;
    5|file)        provider_name='Plain files in ./secrets'; provider_value='file' ;;
    *) return 1 ;;
  esac
}

valid_values='onepassword, keychain, aws-sm, sealed, file'

if [ -n "${TT_SECRETS_PROVIDER:-}" ]; then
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
  printf 'Where should ThreatTracker keep secrets?\n'
  printf '  1) 1Password            (default; needs the op CLI and a service account)\n'
  printf '  2) macOS Keychain       (this Mac only)\n'
  printf '  3) AWS Secrets Manager  (needs AWS credentials or an IAM role)\n'
  printf '  4) Encrypted in the config file\n'
  printf '  5) Plain files in ./secrets (least secure; for testing)\n'

  while :; do
    printf 'Choice [1]: '
    if ! read -r choice; then
      choice=1
    fi
    choice=${choice:-1}
    if resolve_provider "$choice"; then
      break
    fi
    printf 'Please enter 1-5.\n' >&2
  done
fi

printf '\nSelected: %s\n\n' "$provider_name"
if provider_not_ready "$provider_value" init; then
  exit 2
fi

# Run the threattracker CLI: the built binary when there is one, otherwise from
# source (the same rule the Makefile's config targets use).
tt() {
  if [ -x "$repo_root/bin/threattracker" ]; then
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
