#!/usr/bin/env bash
# Every release tarball for <tag> in <dir> must verify against the release's
# provenance, for this repository and this tag. A missing provenance file, a
# tarball short, or one that fails slsa-verifier is a failure (#10).
#
#   scripts/verify-provenance.sh <tag> <dir> [source-uri]
#
# SLSA_VERIFIER names the slsa-verifier binary (default: slsa-verifier on PATH).
set -euo pipefail

tag=${1:?usage: verify-provenance.sh <tag> <dir> [source-uri]}
dir=${2:?usage: verify-provenance.sh <tag> <dir> [source-uri]}
source_uri=${3:-github.com/getnora-io/dozor}
verifier=${SLSA_VERIFIER:-slsa-verifier}
targets="x86_64-unknown-linux-musl aarch64-unknown-linux-musl"

provenance="$dir/dozor-$tag.intoto.jsonl"
if [ ! -f "$provenance" ]; then
  echo "no provenance: $provenance" >&2
  exit 1
fi

for target in $targets; do
  tarball="$dir/dozor-$tag-$target.tar.gz"
  if [ ! -f "$tarball" ]; then
    echo "no tarball: $tarball" >&2
    exit 1
  fi
  "$verifier" verify-artifact "$tarball" \
    --provenance-path "$provenance" \
    --source-uri "$source_uri" \
    --source-tag "$tag"
done
echo "provenance verified for $tag: $targets"
