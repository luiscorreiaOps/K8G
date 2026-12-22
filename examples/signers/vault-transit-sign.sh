#!/bin/sh
# K8G external signer for a HashiCorp Vault Transit ed25519 key.
#
# Signer config command: ["/usr/local/bin/k8g-sign-vault-transit", "<key-name>"]
# Environment: VAULT_ADDR and a Vault token (VAULT_TOKEN or the CLI token
# helper); optional VAULT_TRANSIT_MOUNT (default "transit") and
# VAULT_TRANSIT_KEY_VERSION (pin the version whose public key is in the
# K8G policy, so a rotation cannot silently change the signing key).
#
# Reads the exact bytes to sign on stdin and prints the base64 Ed25519
# signature. Plain Ed25519 (RFC 8032) is used: never set prehashed=true,
# which with hash_algorithm=sha2-512 selects Ed25519ph and produces
# signatures K8G rejects.
set -eu
key=${1:?usage: vault-transit-sign.sh <transit-key-name>}
mount=${VAULT_TRANSIT_MOUNT:-transit}
input=$(base64 | tr -d '\n')
if [ -n "${VAULT_TRANSIT_KEY_VERSION:-}" ]; then
  sig=$(vault write -field=signature "$mount/sign/$key" input="$input" key_version="$VAULT_TRANSIT_KEY_VERSION")
else
  sig=$(vault write -field=signature "$mount/sign/$key" input="$input")
fi
case $sig in
  vault:v*:*) ;;
  *) echo "unexpected Vault Transit signature format" >&2; exit 1 ;;
esac
# Strip the "vault:v<N>:" version prefix; the rest is the base64 signature.
printf '%s\n' "${sig#vault:v*:}"
