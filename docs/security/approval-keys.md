# Approval keys: external custody and multi-party approval

Every `lab-remediate execute` needs an Ed25519-signed approval bound to the
exact plan, policy digest, validity window and a single-use nonce. By default
`lab-remediate init` generates the approver key as a local seed file
(`approver-key.json`). This page covers two options that keep working with
everything else unchanged:

- **External key custody**: the approver (or break-glass) key stays in a KMS,
  HSM or Vault, and K8G asks it for signatures through a command.
- **Multi-party approval (quorum)**: the policy requires N distinct trusted
  approvers to sign the same approval before it can be executed.

Existing policies, approvals, key files and flags behave exactly as before: a
policy without the new fields is a single-approver policy with the same digest,
and an approval without co-signatures has the same signed payload.

## External signer

### Contract

An external signer is a command K8G runs directly (an argv, never a shell):

1. K8G writes the exact bytes to sign (the approval payload, at most 4096
   bytes) to the command's stdin.
2. The command prints the base64 (standard alphabet) 64-byte **pure Ed25519**
   (RFC 8032) signature on stdout. Surrounding whitespace is ignored.
3. K8G verifies the signature against the configured public key and refuses
   it if it does not verify, before the approval exists.

The command inherits K8G's environment (so it finds `VAULT_ADDR`, AWS or Google
credentials), is killed after its timeout (default 30s, at most 120s), and its
stdout is capped at 1 KiB. Errors name what failed (could not run, exit
status, timeout, malformed or non-verifying output) and never include the
command's output. In the CLI the command's stderr goes to the terminal, so
backend errors are visible to the person running it; the operator discards it,
because it could echo credentials into Pod logs.

The configuration is a private JSON file (mode 0600 or stricter, strictly
decoded):

```json
{
  "version": "k8g-signer-v1",
  "command": ["/usr/local/bin/k8g-sign-vault-transit", "k8g-approver"],
  "publicKey": "<base64 32-byte Ed25519 public key>",
  "timeoutSeconds": 30
}
```

`command[0]` must be an absolute path. `publicKey` must also be trusted by the
policy for the role it signs in: an approver key (`approverPublicKey` or
`approverPublicKeys`) for `approve`, `cosign`, `auto-approve` and `auto-run`;
`breakGlassPublicKey` for `break-glass-approve`.

### Using it

Create the authority with the external public key, so no local approver seed is
ever written:

```sh
k8g lab-remediate init --enable-lab --directory ./authority \
  --approver-public-key "$(cat approver.pub.b64)" \
  --namespace k8g-action-lab --target Deployment/scale-demo:scale:1:3 \
  --executor-kubeconfig executor.kubeconfig --verifier-kubeconfig verifier.kubeconfig
```

`--break-glass-public-key` does the same for the break-glass key. Then pass
`--signer-config signer.json` instead of `--key` to `approve`, `cosign`,
`break-glass-approve`, `auto-approve` and `auto-run`, or
`--auto-approve-signer-config` instead of `--auto-approve-key` to
`serve-gateway`. Exactly one of the two may be given.

The operator takes `--remediation-signer-config` instead of
`--remediation-key` (`signerConfigPath` in `--clusters-config`). In the chart,
set `operator.remediation.signerConfigFile` (or
`operator.clusters[].remediation.signerConfigFile`) to the key of the config in
`existingSecret`. The k8g image is built `FROM scratch`, so the signer command
and anything it needs (shell, CLI, CA bundle) must be added by a derived image.

### Backends

All four produce raw pure Ed25519 signatures. Hash-then-sign variants
(Ed25519ph/HashEdDSA) produce different signatures and are rejected by K8G.

| Backend | Key type | Sign call | Avoid | Public key |
|---|---|---|---|---|
| HashiCorp Vault Transit | `type=ed25519` | `POST <mount>/sign/<key>` with base64 `input`; returns `vault:v<N>:<base64>` | `prehashed=true` with `hash_algorithm=sha2-512` (Ed25519ph, Vault Enterprise) | `keys."<N>".public_key` of `GET <mount>/keys/<key>`, base64 of the raw 32 bytes |
| AWS KMS | `ECC_NIST_EDWARDS25519`, usage `SIGN_VERIFY` | `Sign` with `SigningAlgorithm=ED25519_SHA_512` and `MessageType=RAW` (messages up to 4096 bytes) | `ED25519_PH_SHA_512` with `MessageType=DIGEST` (HashEdDSA) | `GetPublicKey` returns DER SubjectPublicKeyInfo; the raw key is its last 32 bytes |
| Google Cloud KMS | `EC_SIGN_ED25519` (PureEdDSA; listed for the `SOFTWARE` protection level only) | `asymmetricSign` with the payload in `data` | the `digest` field | `getPublicKey` PEM; the raw key is the last 32 bytes of its DER |
| PKCS#11 token or HSM | Ed25519 (`CKK_EC_EDWARDS`) | `CKM_EDDSA` without parameters, for example `pkcs11-tool --sign --mechanism EDDSA` | Ed25519ph/ctx mechanism parameters | export the public key object; raw 32 bytes |

Sources: Vault Transit API (`/transit/sign`, `prehashed`,
`signature_context`), AWS KMS `Sign` API and key spec reference
(`ECC_NIST_EDWARDS25519`), Google Cloud KMS algorithm reference
(`EC_SIGN_ED25519`) and `asymmetricSign` API, OpenSC `pkcs11-tool` manual.
Check them for your version; K8G's verification step catches a wrapper that
returns anything else.

### Wrapper scripts

Ready-to-adapt wrappers are in [`examples/signers/`](../../examples/signers/).
Install one at an absolute path, make it executable, and point `command` at it.

**Vault Transit** ([`vault-transit-sign.sh`](../../examples/signers/vault-transit-sign.sh)):

```sh
vault secrets enable transit
vault write -f transit/keys/k8g-approver type=ed25519
vault read -format=json transit/keys/k8g-approver | jq -r '.data.keys["1"].public_key'
```

The signer needs only `update` on `transit/sign/k8g-approver`. The wrapper
sends `input=<base64 payload>` without `prehashed` or `hash_algorithm` and
strips the `vault:v<N>:` prefix. Set `VAULT_TRANSIT_KEY_VERSION` to pin the
version whose public key is in the policy: after a rotation Vault signs with
the newest version, whose signatures K8G rejects until the policy trusts the
new public key.

**AWS KMS** ([`aws-kms-sign.sh`](../../examples/signers/aws-kms-sign.sh)):

```sh
aws kms create-key --key-spec ECC_NIST_EDWARDS25519 --key-usage SIGN_VERIFY
aws kms get-public-key --key-id alias/k8g-approver --query PublicKey --output text \
  | base64 -d | tail -c 32 | base64
```

The wrapper runs `aws kms sign --message fileb://<payload> --message-type RAW
--signing-algorithm ED25519_SHA_512 --query Signature --output text`. Grant
`kms:Sign` on the key; a `kms:SigningAlgorithm` condition of `ED25519_SHA_512`
keeps the key from being used for HashEdDSA.

**Google Cloud KMS** ([`gcp-kms-sign.sh`](../../examples/signers/gcp-kms-sign.sh)):

```sh
gcloud kms keys create k8g-approver --keyring <ring> --location <loc> \
  --purpose asymmetric-signing --default-algorithm ec-sign-ed25519 --protection-level software
gcloud kms keys versions get-public-key 1 --key k8g-approver --keyring <ring> \
  --location <loc> --output-file approver.pem
openssl pkey -pubin -in approver.pem -outform DER | tail -c 32 | base64
```

The wrapper POSTs `{"data": "<base64 payload>"}` to
`https://cloudkms.googleapis.com/v1/<CryptoKeyVersion>:asymmetricSign` with a
`gcloud auth print-access-token` bearer token (passed in a private header file,
not argv) and prints `.signature`. Grant `roles/cloudkms.signer` on the key.

**PKCS#11** ([`pkcs11-sign.sh`](../../examples/signers/pkcs11-sign.sh)): runs
`pkcs11-tool --module <module> --login --pin env:PKCS11_PIN --sign --mechanism
EDDSA --id <id>` and base64-encodes the raw signature. Confirm the token lists
`EDDSA` in `pkcs11-tool --list-mechanisms` first.

## Multi-party approval (quorum)

### Policy

```sh
k8g lab-remediate keygen --out bob.json          # prints {"publicKey": ..., "keyID": ...}
k8g lab-remediate init ... \
  --co-approver-public-key "<bob's publicKey>" \
  --co-approver-public-key "<carol's publicKey>" \
  --required-approvals 2
```

This writes `approverPublicKeys` (up to 9 keys besides `approverPublicKey`) and
`requiredApprovals` (1 to the number of trusted approver keys; 0 or absent
means 1) into the policy. Any trusted approver key may be held externally.

### Approving

```sh
# Alice creates the approval.
k8g lab-remediate approve --plan plan.json --policy policy.json --key alice.json \
  --confirm-plan <plan-id> --out approval-1.json
# Bob reviews the same plan and co-signs.
k8g lab-remediate cosign --plan plan.json --policy policy.json --approval approval-1.json \
  --key bob.json --confirm-plan <plan-id> --out approval-2.json
k8g lab-remediate execute --approval approval-2.json ...
```

Every signer signs the identical payload (the approval without its
signatures). `cosign` checks that the approval is still bound to the plan and
policy, within validity and correctly signed so far, and refuses a key that
already signed, an untrusted key, and an approval that already has the
required signatures. Verification at execute time requires exactly
`requiredApprovals` valid signatures from distinct trusted keys, all over the
same payload and inside the approval's validity window. Replay protection is
unchanged: the nonce is part of the payload, so the approval is single-use
whatever set of co-signers it carries.

An approval that needs more than one signature is valid until its plan
expires (plans live 5 minutes), instead of the usual 2 minutes, so co-signers
have time to review. Co-signing or executing after that fails.

Each audit record of the execution lists every approver in `approverKeyIDs`
(creator first), in addition to `approverKeyID`.

### Break-glass under quorum

By default a break-glass approval counts as **one** signature: under
`requiredApprovals: N` it still needs N-1 co-signatures from approver keys
(the break-glass key cannot co-sign). A single compromised break-glass key
therefore cannot execute alone, and emergency access still involves another
person. A policy can opt into a lone break-glass signature with
`init --break-glass-bypasses-quorum` (`breakGlassBypassesQuorum: true`), for
teams whose break-glass key is itself protected by a multi-person control
(for example an HSM quorum or a sealed procedure). That choice is visible in
the policy and its digest, break-glass approvals still need a reason and pass
every policy check, and the audit trail marks them.

### Automation

Automatic remediation signs with one machine key, so it cannot satisfy a
quorum. A policy with `requiredApprovals` above 1 is rejected if any target
declares `autoRemediate`, which keeps `auto-approve`, `auto-run`, the gateway's
`/auto-execute` and the operator from bypassing it.
