#!/usr/bin/env bash
# Prove that a swapped archive is refused. Builds a valid but different copy of
# the scanned archive (same images, another index) and checks that promotion
# rejects it and pushes nothing.
#
# Usage: release-swap-check.sh ARCHIVE ARCHIVE_SHA256 INDEX_DIGEST REGISTRY/NAME
#   REGISTRY is a throwaway one (TT_PROMOTE_INSECURE=1). Needs skopeo and jq.
set -euo pipefail

archive=$1 sha=$2 index=$3 repo=$4
scripts=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT
fail() { echo "FAIL $1" >&2; exit 1; }

# The substitute: the index gains an annotation, so it is a new, self-consistent
# index that a registry accepts.
mkdir "$work/oci"
tar -xf "$archive" -C "$work/oci"
jq -c '.annotations["swapped"] = "true"' "$work/oci/blobs/${index/://}" >"$work/index.new"
new=$(sha256sum "$work/index.new" | cut -d' ' -f1)
size=$(wc -c <"$work/index.new" | tr -d ' ')
mv "$work/index.new" "$work/oci/blobs/sha256/$new"
jq -c --arg d "sha256:$new" --argjson s "$size" '.manifests[0].digest = $d | .manifests[0].size = $s' "$work/oci/index.json" >"$work/index.json"
mv "$work/index.json" "$work/oci/index.json"
# Same entry names as the original: no leading "./".
(cd "$work/oci" && tar -cf ../swapped.tar -- *)
swapped_sha=$(sha256sum "$work/swapped.tar" | cut -d' ' -f1)

refused() { # description ref-tag archive sha index
  local out
  if out=$("$scripts/release-promote.sh" "$3" "$4" "$5" "$repo:$2" 2>&1); then
    fail "$1: it was promoted"
  fi
  grep -q 'release-verify:' <<<"$out" || fail "$1: failed for another reason: $out"
  if skopeo inspect --raw --tls-verify=false "docker://$repo:$2" >/dev/null 2>&1; then
    fail "$1: something was pushed"
  fi
  echo "PASS refused, nothing pushed: $1"
}

refused 'a swapped archive' swap-1 "$work/swapped.tar" "$sha" "$index"
refused 'a swapped archive with its own checksum but the scanned index' swap-2 "$work/swapped.tar" "$swapped_sha" "$index"
refused 'no expected values' swap-3 "$archive" '' ''

# Control: the substitute really is promotable, so only the check stopped it.
"$scripts/release-promote.sh" "$work/swapped.tar" "$swapped_sha" "sha256:$new" "$repo:swap-control" >/dev/null 2>&1 ||
  fail 'control: the substitute could not be promoted with its own values'
echo 'PASS control: the substitute is a valid archive'
