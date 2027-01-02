#!/usr/bin/env bash
# Refuse a release archive that is not the one that was scanned. The expected
# values come from the digests recorded before the scans, never from the
# archive itself.
#
# Usage: release-verify.sh ARCHIVE ARCHIVE_SHA256 INDEX_DIGEST
set -euo pipefail

archive=$1 want_sha=$2 want_index=$3
[[ $want_sha =~ ^[0-9a-f]{64}$ ]] || { echo "release-verify: no expected archive sha256; refusing $archive" >&2; exit 1; }
[[ $want_index =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "release-verify: no expected index digest; refusing $archive" >&2; exit 1; }

got_sha=$(sha256sum "$archive" | cut -d' ' -f1)
if [ "$got_sha" != "$want_sha" ]; then
  echo "release-verify: $archive is not the scanned archive: sha256 $got_sha, expected $want_sha" >&2
  exit 1
fi
got_index=$(tar -xOf "$archive" index.json | jq -er '.manifests[0].digest')
if [ "$got_index" != "$want_index" ]; then
  echo "release-verify: $archive holds index $got_index, expected $want_index" >&2
  exit 1
fi
echo "release-verify: $archive is the scanned archive ($want_index)" >&2
