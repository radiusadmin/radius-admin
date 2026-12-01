#!/bin/bash
# Build and sign the profiles catalog (SPEC section 32) from HEAD's vendor profiles. Run by
# .github/workflows/profiles-catalog.yml; works the same in a sandbox with a throwaway key.
#   UPDATE_SIGNING_KEY="$(cat key.pem)" tools/profiles/make-catalog.sh OUTDIR
# Writes OUTDIR/vendor-profiles-catalog.json and .sig and prints the serial. The key must be
# ECDSA P-384 and match deploy/keys/update-signing.pem, the public key the servers pin, or
# nothing is written.
set -euo pipefail
export LC_ALL=C
umask 077
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
die() { printf 'make-catalog: %s\n' "$*" >&2; exit 1; }

OUT=${1:?usage: make-catalog.sh OUTDIR}
PINNED=${PINNED_KEY:-$REPO/deploy/keys/update-signing.pem}
[[ -n ${UPDATE_SIGNING_KEY:-} ]] || die "UPDATE_SIGNING_KEY is empty"
[[ -s $PINNED ]] || die "$PINNED is missing: commit the public key the servers pin first"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf '%s\n' "$UPDATE_SIGNING_KEY" > "$work/key.pem"
openssl pkey -in "$work/key.pem" -noout -text 2>/dev/null | grep -q 'ASN1 OID: secp384r1' \
    || die "the signing key is not an ECDSA P-384 private key"
openssl pkey -in "$work/key.pem" -pubout -out "$work/pub.pem" 2>/dev/null
[[ $(openssl pkey -pubin -in "$work/pub.pem" -outform DER | sha256sum) == \
   $(openssl pkey -pubin -in "$PINNED" -outform DER | sha256sum) ]] \
    || die "the signing key does not match $PINNED (servers could not verify this catalog)"

TOOL=$REPO/tools/profiles/catalog.py
python3 -I "$TOOL" check >&2 || die "the profile files and vendor_profiles/_catalog.json differ"
name=vendor-profiles-catalog.json
python3 -I "$TOOL" build "$work/$name" >&2
python3 -I "$TOOL" sign "$work/key.pem" "$work/$name" "$work/$name.sig" >&2
python3 -I "$TOOL" verify "$PINNED" "$work/$name" "$work/$name.sig" >&2 \
    || die "the catalog signature does not verify with $PINNED"
mkdir -p "$OUT"
cp "$work/$name" "$work/$name.sig" "$OUT/"
chmod 0644 "$OUT/$name" "$OUT/$name.sig"
python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["serial"])' "$OUT/$name"
