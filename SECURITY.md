# Security policy

This is pre-release software. Report vulnerabilities privately to the repository
maintainer through GitHub's private vulnerability reporting if enabled; otherwise
request a private contact without posting credentials or exploit data publicly.
There is no established response SLA yet.

Diagnostic commands and the REST API collect scoped Kubernetes data without
mutation routes. The separate `lab-remediate` flow supports a fixed allowlist of
signed, policy-bound operations against explicitly configured targets, with
separate identities and verification; the repository's E2E policy is confined
to the disposable fixture. It does not prevent other programs using their own
credentials from changing a cluster. The optional local model cannot authorize
or execute actions. The opt-in Guardian admission webhook enforces configured
rules only for requests routed through Kubernetes admission; it is not a general
runtime firewall or protection against sufficiently privileged administrators.
Its current validation is limited to the local kind lab.

Use a minimal read-only ServiceAccount, trusted kubeconfig and verified TLS.
`--allow-exec-auth` permits the configured credential executable to run with your
OS privileges; only enable it for configurations you trust. Local host compromise
and compromised Kubernetes API servers are outside the enforcement boundary.

Evidence includes resource names and status. Raw logs, Event messages, manifests
and Secret data are omitted, but allowlisting is not universal secret detection.
Bundles use restrictive creation permissions and integrity hashes. Encryption at
rest is available as an opt-in Evidence Vault (AES-256-GCM; `k8g store`/`watch
--store-key-file`), not applied by default; signatures or tamper-proof audit
storage for evidence bundles are still not provided. Protect parent directories,
the vault key file, and delete exports when no longer needed. The lab executor
fsyncs private intent, nonce and result records as a hash-chained sequence that
`lab-remediate verify-audit` can independently re-derive to detect gaps,
duplicates or retroactively edited records -- tamper-evident, not WORM or
encrypted audit storage. Deleting or replacing trusted local state can
invalidate replay protection; the OS owner must protect the policy, key and
state directory. No automated retention is performed. Never share the approval
key with models or mount it in the diagnostic API pod.

`make sbom` generates a CycloneDX 1.6 software bill of materials
(`.cache/sbom/k8g.cdx.json`) from the actual `go.mod`/`go.sum` module graph via
`cyclonedx-gomod`; it is not yet published with releases (there is no release
process yet) and is not independently signed. `go run golang.org/x/vuln/cmd/govulncheck`
is run on every `make check`/CI pass; see the CI workflow for the exact command.

See [threat model](docs/security/threat-model.md).
