#!/usr/bin/env bash
# Copy a release archive to a registry exactly as it is: the same image index,
# so the digest that was scanned is the digest that is tagged and signed. The
# archive must match the scan job's values before anything is pushed.
#
# Usage: release-promote.sh ARCHIVE ARCHIVE_SHA256 INDEX_DIGEST REF...
#   (REF is registry/name:tag)
#   prints the index digest on stdout. Needs skopeo and jq.
#   TT_PROMOTE_INSECURE=1 allows a plain HTTP registry (the local rehearsal).
set -euo pipefail

archive=$1 sha=$2 digest=$3
shift 3
[ "$#" -gt 0 ] || { echo "release-promote: no destination" >&2; exit 2; }

"$(dirname -- "${BASH_SOURCE[0]}")/release-verify.sh" "$archive" "$sha" "$digest"
copy_tls=() inspect_tls=()
if [ "${TT_PROMOTE_INSECURE:-}" = 1 ]; then
  copy_tls=(--dest-tls-verify=false) inspect_tls=(--tls-verify=false)
fi

for ref in "$@"; do
  skopeo copy --quiet --all --preserve-digests ${copy_tls[@]+"${copy_tls[@]}"} "oci-archive:$archive" "docker://$ref" >&2
  got=sha256:$(skopeo inspect --raw ${inspect_tls[@]+"${inspect_tls[@]}"} "docker://$ref" | sha256sum | cut -d' ' -f1)
  if [ "$got" != "$digest" ]; then
    echo "release-promote: $ref is $got, the archive is $digest" >&2
    exit 1
  fi
  echo "release-promote: $ref is $digest" >&2
done
echo "$digest"
