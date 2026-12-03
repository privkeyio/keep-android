#!/usr/bin/env bash
# Checks that a release tag is an annotated tag carrying a good GPG signature
# from a release signer: a key in keys/privkeyio-signing-key.asc whose primary
# fingerprint is listed in keys/release-signers.txt, or in the file named by
# RELEASE_SIGNERS_FILE. The tag must already
# exist locally, at refs/tags/<tag> or at the ref given.
#
# Usage: scripts/verify-release-tag.sh <tag> [ref]
set -euo pipefail

TAG="${1:?usage: $0 <tag> [ref]}"
REF="${2:-refs/tags/$TAG}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KEYRING_SRC="$ROOT/keys/privkeyio-signing-key.asc"
SIGNERS="${RELEASE_SIGNERS_FILE:-$ROOT/keys/release-signers.txt}"

# Resolve the ref once, so every check below reads the same tag object.
OID="$(git -C "$ROOT" rev-parse --verify --quiet "$REF" 2>/dev/null)" \
  && [ "$(git -C "$ROOT" cat-file -t "$OID")" = tag ] \
  || { echo "error: $TAG is not an annotated tag" >&2; exit 1; }
# The signature covers the name inside the tag object, not the ref, so a signed
# old tag pushed under a new name must not pass as that release.
OBJECT="$(git -C "$ROOT" cat-file tag "$OID")"
NAME="$(printf '%s\n' "$OBJECT" | sed -n '1,/^$/s/^tag //p')"
[ "$NAME" = "$TAG" ] \
  || { echo "error: $REF holds the signed tag '$NAME'" >&2; exit 1; }
# git picks the verifier from the signature, so an SSH or X.509 one would not
# reach gpg at all.
printf '%s\n' "$OBJECT" | grep -Fx -- '-----BEGIN PGP SIGNATURE-----' >/dev/null \
  || { echo "error: $TAG has no OpenPGP signature" >&2; exit 1; }

# Verify against a keyring holding only the published keys, so a signature
# from any other key in the caller's own keyring cannot pass.
GNUPGHOME="$(mktemp -d)"
export GNUPGHOME
trap 'rm -rf "$GNUPGHOME"' EXIT
gpg --batch --quiet --import "$KEYRING_SRC"

STATUS="$(git -C "$ROOT" -c gpg.format=openpgp verify-tag --raw "$OID" 2>&1 || true)"
FPR="$(printf '%s\n' "$STATUS" | awk '$1 == "[GNUPG:]" && $2 == "VALIDSIG" { print $NF; exit }')"
if [ -z "$FPR" ] || ! printf '%s\n' "$STATUS" | grep -q '^\[GNUPG:\] GOODSIG ' \
  || printf '%s\n' "$STATUS" | grep -qE '^\[GNUPG:\] (BADSIG|ERRSIG|EXPSIG|EXPKEYSIG|REVKEYSIG) '; then
  printf '%s\n' "$STATUS" >&2
  echo "error: $TAG has no good GPG signature from a key in keys/privkeyio-signing-key.asc" >&2
  exit 1
fi
if ! grep -v '^#' "$SIGNERS" | tr -d ' \t\r' | grep -qx "$FPR"; then
  echo "error: $TAG is signed by $FPR, which is not in $SIGNERS" >&2
  exit 1
fi
echo "$TAG is signed by release signer $FPR"
