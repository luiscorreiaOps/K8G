#!/bin/sh
# K8G external signer for an Ed25519 key in a PKCS#11 token or HSM, through
# OpenSC pkcs11-tool. The token must support CKM_EDDSA: check that
# `pkcs11-tool --module <module> --list-mechanisms` lists EDDSA.
#
# Signer config command: ["/usr/local/bin/k8g-sign-pkcs11", "<module.so>", "<key-id-hex>"]
# Environment: PKCS11_PIN, read by pkcs11-tool itself (--pin env:...), so
# the PIN never appears in argv.
#
# CKM_EDDSA without mechanism parameters is pure Ed25519 (RFC 8032), what
# K8G verifies; pkcs11-tool writes the raw 64-byte signature.
set -eu
module=${1:?usage: pkcs11-sign.sh <module.so> <key-id-hex>}
id=${2:?usage: pkcs11-sign.sh <module.so> <key-id-hex>}
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cat > "$dir/in"
pkcs11-tool --module "$module" --login --pin env:PKCS11_PIN \
  --sign --mechanism EDDSA --id "$id" \
  --input-file "$dir/in" --output-file "$dir/sig" 1>&2
base64 < "$dir/sig" | tr -d '\n'
echo
