#!/usr/bin/env bash
# Refuse to start published images unless TT_VERSION is a release version
# (vMAJOR.MINOR.PATCH) and this checkout is that release: the Compose file and
# the images belong together. Says nothing when Compose builds locally.
# unlock.sh and rotate-key.sh run it before they start a service.
set -euo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

# The compose file needs the published address and port to parse at all.
if [ -z "${TT_BIND_ADDR:-}" ] || [ -z "${TT_PORT:-}" ]; then
  bind=$("$repo_root/scripts/read-bind.sh")
  export TT_BIND_ADDR=${bind% *} TT_PORT=${bind#* }
fi

# The images Compose would really use, whether TT_VERSION and COMPOSE_FILE come
# from the environment or from .env.
images=$(docker compose config --images)
published=$(grep '^ghcr\.io/theomegabit/threat-tracker' <<<"$images" || true)
[ -n "$published" ] || exit 0

release='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
while IFS= read -r image; do
  version=${image##*:}
  if [[ ! $version =~ $release ]]; then
    printf 'check-release: TT_VERSION must be a release version like v1.2.3, not "%s"; nothing was started\n' "$version" >&2
    exit 1
  fi
  if ! tags=$(git tag --points-at HEAD 2>/dev/null) || ! grep -qxF "$version" <<<"$tags"; then
    printf 'check-release: TT_VERSION is %s but this checkout is not tagged %s; run "git fetch --tags && git checkout %s", or remove the release lines from .env to build locally; nothing was started\n' "$version" "$version" "$version" >&2
    exit 1
  fi
done <<<"$published"
