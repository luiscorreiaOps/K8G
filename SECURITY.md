# Security policy

## Reporting a vulnerability

K8G is pre-release software. Report vulnerabilities privately through GitHub's
private vulnerability reporting for this repository. If it is unavailable, ask
the maintainer for a private contact; do not post credentials or exploit details
publicly. There is no response SLA yet.

## Security model

- **Diagnostics are read-only.** Scans, investigations and the REST, MCP and A2A
  interfaces use a GET-only transport and expose no mutation route. They do not
  stop other programs using their own credentials from changing the cluster.
- **Models are advisory.** The optional local model cannot authorize or execute
  anything, and only loopback model endpoints are accepted.
- **Remediation is explicit.** `lab-remediate`, its execution gateway and the
  operator's `RemediationPlan` run a fixed allowlist of signed, policy-bound
  operations with separate executor and verifier identities and
  independent verification. It targets a loopback API server unless the exact
  remote host is named with `--allow-remote-endpoint`; use it only against
  clusters intended for that purpose.
- **Outbound calls are constrained.** No client follows redirects; endpoints
  that receive credentials (Slack, Teams, Jira, PagerDuty, OIDC, Git hosts, the
  audit sink) must use https except on loopback; A2A push URLs must reach a
  public address unless the host is allowlisted. Logs never include tokens,
  secret-bearing URLs or request bodies.
- **Admission enforcement is opt-in.** The Guardian webhook enforces configured
  rules for requests routed through Kubernetes admission. It is not a runtime
  firewall and does not protect against sufficiently privileged administrators.

## Operating guidance

- Use a minimal read-only ServiceAccount, a trusted kubeconfig and verified TLS.
- `--allow-exec-auth` runs the kubeconfig's credential plugin (for example
  `aws eks get-token`) with your OS privileges; enable it only for trusted
  configurations.
- Evidence contains resource names and status. Raw logs, Event messages,
  manifests and Secret data are omitted, but this allowlisting is not universal
  secret detection. Delete exports when no longer needed.
- Encryption at rest for evidence is opt-in (Evidence Vault, AES-256-GCM via
  `k8g store` and `watch --store-key-file`).
- Remediation state (policy, signing key, nonces, hash-chained audit log) lives
  on the local filesystem; protect that directory. Never give the approval key to
  a model or mount it in the diagnostic API Pod. To keep the audit log beyond
  the host's reach, set an audit sink (`--audit-sink-url`, chart
  `operator.auditSink`) backed by immutable storage.
- Local host compromise and a compromised Kubernetes API server are outside the
  enforcement boundary.

## Supply chain

`make check` runs `staticcheck`; CI also runs `govulncheck` and `make security`
(gosec with G304 excluded: K8G reads files the operator names on the command
line). `make sbom` generates a CycloneDX 1.6 SBOM from the module graph. The
release workflow signs checksums and the SBOM with keyless cosign and attaches
build provenance; no release has been published yet.

See the [threat model](docs/security/threat-model.md) for per-threat controls
and limits.
