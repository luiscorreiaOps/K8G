#!/bin/sh
# K8G external signer for an AWS KMS ECC_NIST_EDWARDS25519 key.
#
# Signer config command: ["/usr/local/bin/k8g-sign-aws-kms", "<key-id, ARN or alias/name>"]
# Environment: the usual AWS CLI credentials and region; the caller needs
# kms:Sign on the key.
#
# ED25519_SHA_512 with --message-type RAW is pure Ed25519 (RFC 8032), what
# K8G verifies. ED25519_PH_SHA_512 (MessageType DIGEST) is HashEdDSA and
# produces signatures K8G rejects. KMS signs at most 4096 bytes of raw
# message; K8G never sends more.
set -eu
key=${1:?usage: aws-kms-sign.sh <key-id|key-arn|alias/name>}
msg=$(mktemp)
trap 'rm -f "$msg"' EXIT
cat > "$msg"
# The CLI prints the Signature blob base64-encoded with --output text.
aws kms sign \
  --key-id "$key" \
  --message "fileb://$msg" \
  --message-type RAW \
  --signing-algorithm ED25519_SHA_512 \
  --query Signature \
  --output text
