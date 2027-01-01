#!/usr/bin/env bash
# Write one platform's image out of a release archive (the multi-platform OCI
# archive that CI builds and later promotes), for scanning and testing. Nothing
# is rebuilt: the image config digest must equal the one the index names.
#
# Usage: release-platform.sh ARCHIVE ARCH OUTPUT REF
#   writes a `docker load` archive to OUTPUT, tagged REF. Needs skopeo and jq.
set -euo pipefail

archive=$1 arch=$2 output=$3 ref=$4
blob() { tar -xOf "$archive" "blobs/${1/://}"; }

index=$(tar -xOf "$archive" index.json | jq -er '.manifests[0].digest')
manifest=$(blob "$index" | jq -er --arg a "$arch" '.manifests[] | select(.platform.os == "linux" and .platform.architecture == $a) | .digest')
want=$(blob "$manifest" | jq -er '.config.digest')

skopeo copy --quiet --override-os linux --override-arch "$arch" "oci-archive:$archive" "docker-archive:$output:$ref"

got=$(tar -xOf "$output" manifest.json | jq -er '.[0].Config')
got=${got##*/}
if [ "${got%.json}" != "${want#sha256:}" ]; then
  echo "release-platform: $output is not the linux/$arch image of $archive (config $got, want $want)" >&2
  exit 1
fi
echo "linux/$arch: manifest $manifest, config $want"
