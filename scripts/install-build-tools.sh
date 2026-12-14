#!/bin/bash
# Installs the Android build-tools that Dockerfile.reproducible pins, checked
# against the same SHA-256, into the directory given as $1. Used by workflows
# that run apksigner on the runner, so it is never an unpinned download.
set -euo pipefail

DEST="${1:?usage: install-build-tools.sh <dest-dir>}"
DOCKERFILE="$(cd "$(dirname "$0")/.." && pwd)/Dockerfile.reproducible"

arg() {
    local v
    v=$(sed -nE "s/^ARG $1=([^[:space:]]+)$/\1/p" "$DOCKERFILE")
    [ -n "$v" ] && [ "$(printf '%s\n' "$v" | wc -l)" = 1 ] \
        || { echo "error: expected exactly one ARG $1 in $DOCKERFILE" >&2; exit 1; }
    printf '%s\n' "$v"
}

VERSION=$(arg ANDROID_BUILD_TOOLS_VERSION)
ZIP=$(arg ANDROID_BUILD_TOOLS_URL_BASENAME)
SHA256=$(arg ANDROID_BUILD_TOOLS_SHA256)

[ ! -e "$DEST" ] || { echo "error: $DEST already exists" >&2; exit 1; }
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

curl --proto '=https' --tlsv1.2 -fsSL \
    "https://dl.google.com/android/repository/$ZIP" -o "$WORK/bt.zip"
echo "$SHA256  $WORK/bt.zip" | sha256sum -c -
unzip -q "$WORK/bt.zip" -d "$WORK/x"
[ "$(find "$WORK/x" -mindepth 1 -maxdepth 1 | wc -l)" = 1 ] \
    || { echo "error: $ZIP layout unexpected (expected 1 top-level dir)" >&2; exit 1; }
mkdir -p "$(dirname "$DEST")"
mv "$WORK"/x/* "$DEST"
grep -qx "Pkg.Revision=$VERSION" "$DEST/source.properties" \
    || { echo "error: $DEST is not build-tools $VERSION" >&2; exit 1; }
[ -x "$DEST/apksigner" ] || { echo "error: no apksigner in $DEST" >&2; exit 1; }
