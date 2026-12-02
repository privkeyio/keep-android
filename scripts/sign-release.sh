#!/usr/bin/env bash
# Adds the caller's GPG signature to a GitHub release's SHA256SUMS.asc.
#
# Any key in keys/privkeyio-signing-key.asc may sign. Signatures are appended,
# so one maintainer can sign alone and another can add theirs later; gpg
# --verify reports each one. Before signing, the release tag must carry a
# signature from a fingerprint in the signer's own pinned list, and each
# release APK must match a rebuild of that tag in the pinned container, so a
# signature vouches that the published files come from the signed source.
#
# Needs docker with BuildKit, apksigcopier and apksigner on PATH, and the
# release signer fingerprints from docs/REPRODUCIBLE_BUILDS.md Section 5.3,
# one per line, in ~/.config/keep-android/release-signers.txt (or the file
# named by KEEP_RELEASE_SIGNERS). That list lives outside the repo so a change
# to keys/ or to the tag cannot widen it.
#
# Usage: scripts/sign-release.sh <tag> [gpg-key-id]
set -euo pipefail

TAG="${1:?usage: $0 <tag> [gpg-key-id]}"
KEY="${2:-}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KEYRING_SRC="${ROOT}/keys/privkeyio-signing-key.asc"
[ -f "$KEYRING_SRC" ] || { echo "error: $KEYRING_SRC not found" >&2; exit 1; }

REPO=privkeyio/keep-android
PINNED="${KEEP_RELEASE_SIGNERS:-${XDG_CONFIG_HOME:-$HOME/.config}/keep-android/release-signers.txt}"
[ -s "$PINNED" ] || { echo "error: no pinned signer list at $PINNED" >&2; exit 1; }
for tool in docker apksigcopier apksigner gh gpg; do
  command -v "$tool" >/dev/null || { echo "error: $tool not found on PATH" >&2; exit 1; }
done

# Refuse to sign unless the published tag carries a release signer's GPG
# signature. It is fetched to a scratch ref so a tag that fails the check never
# replaces the local one.
git -C "$ROOT" fetch --quiet --no-tags --force "https://github.com/$REPO.git" "+refs/tags/$TAG:refs/verify/$TAG"
RELEASE_SIGNERS_FILE="$PINNED" "$ROOT/scripts/verify-release-tag.sh" "$TAG" "refs/verify/$TAG"
COMMIT="$(git -C "$ROOT" rev-parse "refs/verify/$TAG^{commit}")"

WORK="$(mktemp -d)"
# On failure keep $WORK: after `upload --clobber` deletes the old asset, the
# local SHA256SUMS.asc may be the only copy of the existing signatures.
trap 'echo "error: files kept in $WORK; re-upload SHA256SUMS.asc from there" >&2' ERR
cd "$WORK"

gh release download "$TAG" -R "$REPO" -p 'SHA256SUMS' -p '*.apk'
# Decide from the asset list, not from a download failure, so a transient
# error cannot make the script drop the signatures already on the release.
if gh release view "$TAG" -R "$REPO" --json assets -q '.assets[].name' | grep -qx 'SHA256SUMS.asc'; then
  gh release download "$TAG" -R "$REPO" -p 'SHA256SUMS.asc'
else
  echo "no existing SHA256SUMS.asc; this will be the first signature"
fi

sha256sum -c SHA256SUMS

# Rebuild the verified commit, not the working tree, and require every APK the
# checksums cover to match it apart from its signature.
git init -q src
git -C src fetch -q "$ROOT" "refs/verify/$TAG"
git -C src checkout -q --detach "$COMMIT"
DOCKER_BUILDKIT=1 docker build \
  --build-arg KEEP_SHA="$(tr -d '[:space:]' < src/keep.version)" \
  --output type=local,dest=out -f src/Dockerfile.reproducible src
COMPARED=0
for apk in $(awk '{sub(/^\*/, "", $2); print $2}' SHA256SUMS); do
  abi="${apk#keep-android-$TAG-}"; abi="${abi%.apk}"
  [[ "$abi" =~ ^[A-Za-z0-9_-]+$ ]] && [ "$apk" = "keep-android-$TAG-$abi.apk" ] \
    && [ -f "out/app-$abi-release.apk" ] \
    || { echo "error: no rebuilt APK for $apk" >&2; exit 1; }
  apksigcopier compare "$apk" "out/app-$abi-release.apk" \
    || { echo "error: $apk does not match the rebuild of $TAG ($COMMIT)" >&2; exit 1; }
  echo "$apk matches the rebuild of $TAG"
  COMPARED=$((COMPARED + 1))
done
[ "$COMPARED" -gt 0 ] || { echo "error: SHA256SUMS lists no APKs" >&2; exit 1; }

gpg --armor --detach-sign ${KEY:+-u "$KEY"} -o new.asc SHA256SUMS
if [ -f SHA256SUMS.asc ]; then
  cat SHA256SUMS.asc new.asc > combined.asc
else
  mv new.asc combined.asc
fi

# Verify against a keyring holding only the allowed signers, so a signature
# from a key outside keys/privkeyio-signing-key.asc fails here.
export GNUPGHOME="$WORK/gnupg"
mkdir -m 700 "$GNUPGHOME"
gpg -q --import "$KEYRING_SRC"
STATUS="$(gpg --status-fd 1 --verify combined.asc SHA256SUMS 2>/dev/null || true)"
if printf '%s\n' "$STATUS" | grep -qE '^\[GNUPG:\] (BADSIG|ERRSIG)'; then
  printf '%s\n' "$STATUS" >&2
  echo "error: a signature did not verify against keys/privkeyio-signing-key.asc" >&2
  exit 1
fi
printf '%s\n' "$STATUS" | grep '^\[GNUPG:\] VALIDSIG' | awk '{print "signed by " $NF}'

mv combined.asc SHA256SUMS.asc
cp "$KEYRING_SRC" privkeyio-signing-key.asc
gh release upload "$TAG" -R "$REPO" --clobber SHA256SUMS.asc privkeyio-signing-key.asc
echo "uploaded SHA256SUMS.asc and privkeyio-signing-key.asc to $TAG"
cd / && rm -rf "$WORK"
