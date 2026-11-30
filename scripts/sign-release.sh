#!/usr/bin/env bash
# Adds the caller's GPG signature to a GitHub release's SHA256SUMS.asc.
#
# Any key in keys/privkeyio-signing-key.asc may sign. Signatures are appended,
# so one maintainer can sign alone and another can add theirs later; gpg
# --verify reports each one. Before signing, the release APKs are re-hashed
# against SHA256SUMS so a signature always vouches for the published files.
#
# Usage: scripts/sign-release.sh <tag> [gpg-key-id]
set -euo pipefail

TAG="${1:?usage: $0 <tag> [gpg-key-id]}"
KEY="${2:-}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KEYRING_SRC="${ROOT}/keys/privkeyio-signing-key.asc"
[ -f "$KEYRING_SRC" ] || { echo "error: $KEYRING_SRC not found" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

gh release download "$TAG" -R privkeyio/keep-android -p 'SHA256SUMS' -p '*.apk'
gh release download "$TAG" -R privkeyio/keep-android -p 'SHA256SUMS.asc' 2>/dev/null \
  || echo "no existing SHA256SUMS.asc; this will be the first signature"

sha256sum -c SHA256SUMS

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
gh release upload "$TAG" -R privkeyio/keep-android --clobber SHA256SUMS.asc privkeyio-signing-key.asc
echo "uploaded SHA256SUMS.asc and privkeyio-signing-key.asc to $TAG"
