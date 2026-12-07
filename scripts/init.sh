#!/usr/bin/env bash
# ThreatTracker init: ask where secrets should live.
#
# P0 stub. It records the choice by printing the config line it would write and
# stops there: it generates no secrets and creates no files.
#
# Non-interactive: TT_SECRETS_PROVIDER=onepassword|keychain|aws-sm|sealed|file
# skips the prompt. Anything else exits 2.

set -euo pipefail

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
printf 'The line this would add to config/threattracker.yaml:\n\n'
printf 'secrets.provider: %s\n\n' "$provider_value"
printf 'secret generation arrives in P1 (secrets card)\n'
