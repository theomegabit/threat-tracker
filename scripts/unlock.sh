#!/usr/bin/env bash
# ThreatTracker unlock: load startup secrets, hand them to the containers, then
# delete them from disk (design §4.7 "Startup (unlock)").
#
# P0 stub. Nothing reads, writes or deletes a secret yet.

set -euo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)

if [ -f "$repo_root/compose.yaml" ]; then
  # A stack exists but the real unlock does not. Exit non-zero rather than
  # pretend the worker is unlocked.
  printf 'unlock: not implemented yet (P1 secrets card)\n' >&2
  exit 2
fi

printf 'unlock arrives in P1 (secrets card)\n'
exit 0
