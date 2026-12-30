#!/usr/bin/env bash
# Checks that every APK listed in a release's SHA256SUMS is signed by the
# release key alone and matches the rebuilt APK for its ABI apart from the
# signature. Run from the directory holding the published APKs. Needs
# apksigner and apksigcopier on PATH.
#
# Usage: scripts/compare-release-apks.sh <tag> <SHA256SUMS> <rebuild-dir>
set -euo pipefail

TAG="${1:?usage: $0 <tag> <SHA256SUMS> <rebuild-dir>}"
SUMS="${2:?usage: $0 <tag> <SHA256SUMS> <rebuild-dir>}"
OUT="${3:?usage: $0 <tag> <SHA256SUMS> <rebuild-dir>}"
# Same digest as the release workflow's signing certificate check.
RELEASE_CERT_SHA256=3eb0e6f6f4e0962ebd717f84eea47428b73087b686c956633d6a9fcc4c854f50

fail() { echo "error: $*" >&2; exit 1; }

COMPARED=0
LISTED=""
# Every line must name a release APK exactly as sha256sum -c reads it, so the
# signed checksums cannot cover a file this loop did not compare.
while IFS= read -r line || [ -n "$line" ]; do
  hash="${line:0:64}"; sep="${line:64:2}"; apk="${line:66}"
  abi="${apk#keep-android-$TAG-}"; abi="${abi%.apk}"
  [[ "$hash" =~ ^[0-9a-f]{64}$ ]] && { [ "$sep" = "  " ] || [ "$sep" = " *" ]; } \
    && [[ "$abi" =~ ^[A-Za-z0-9_-]+$ ]] && [ "$apk" = "keep-android-$TAG-$abi.apk" ] \
    || fail "unexpected line in $SUMS: $line"
  case " $LISTED " in *" $apk "*) fail "$apk is listed twice" ;; esac
  LISTED="$LISTED $apk"
  [ -f "$OUT/app-$abi-release.apk" ] || fail "no rebuilt APK for $apk"

  certs="$(apksigner verify --print-certs "$apk")" || fail "$apk does not verify"
  # build-tools 36 prints "Signer #1 certificate", 37 prints "V2 Signer: certificate".
  # Any signer line counts, so an unexpected extra one makes the check fail.
  digests="$(printf '%s\n' "$certs" \
    | sed -nE 's/^.*certificate SHA-256 digest: ([0-9a-fA-F]+)$/\1/p' \
    | tr 'A-F' 'a-f' | sort -u)"
  [ "$digests" = "$RELEASE_CERT_SHA256" ] \
    || fail "$apk is not signed by the release key alone (got: $(echo $digests))"

  apksigcopier compare "$apk" "$OUT/app-$abi-release.apk" \
    || fail "$apk does not match the rebuild of $TAG"
  echo "$apk is signed by the release key and matches the rebuild of $TAG"
  COMPARED=$((COMPARED + 1))
done < "$SUMS"
[ "$COMPARED" -gt 0 ] || fail "$SUMS lists no APKs"

# The checksums, the published APKs and the rebuild must cover the same ABIs,
# so no APK on the release sits next to a signature that never covered it.
shopt -s nullglob
for apk in *.apk; do
  case " $LISTED " in *" $apk "*) ;; *) fail "$apk is on the release but not in $SUMS" ;; esac
done
for built in "$OUT"/app-*-release.apk; do
  abi="${built##*/app-}"; abi="${abi%-release.apk}"
  case " $LISTED " in *" keep-android-$TAG-$abi.apk "*) ;; *) fail "the rebuild has $abi, which $SUMS does not list" ;; esac
done
