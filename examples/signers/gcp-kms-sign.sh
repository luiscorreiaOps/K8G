#!/bin/sh
# K8G external signer for a Google Cloud KMS EC_SIGN_ED25519 key version.
#
# Signer config command:
#   ["/usr/local/bin/k8g-sign-gcp-kms",
#    "projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>/cryptoKeyVersions/<v>"]
# Environment: gcloud credentials allowed to call asymmetricSign on the key
# version (roles/cloudkms.signer). Needs curl and jq.
#
# EC_SIGN_ED25519 is PureEdDSA: the raw payload goes in the "data" field,
# never in "digest".
set -eu
version=${1:?usage: gcp-kms-sign.sh <CryptoKeyVersion resource name>}
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
data=$(base64 | tr -d '\n')
# The token goes through a private file, not argv, so other processes
# cannot read it from the process list.
umask 077
printf 'Authorization: Bearer %s\n' "$(gcloud auth print-access-token)" > "$dir/auth"
printf '{"data":"%s"}' "$data" | curl -sS --fail --max-time 20 \
  -X POST \
  -H @"$dir/auth" \
  -H 'Content-Type: application/json' \
  --data-binary @- \
  "https://cloudkms.googleapis.com/v1/$version:asymmetricSign" | jq -er .signature
