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
  The opt-in connectivity probes (`investigate --probe-connectivity-*`) are the
  exception: their transport allows GET plus only `pods/exec`, Pod create and
  delete, and `pods/ephemeralcontainers`.
- **Models are advisory.** The optional model cannot authorize or execute
  anything. Model endpoints must be loopback, an allowlisted on-premises host,
  or a hosted provider that the user explicitly consents to with
  `--model-allow-external`. Requests to any non-loopback endpoint, hosted or
  on-premises, receive pseudonymized names and DLP-scanned prompts, obey an
  optional organization egress policy (`/etc/k8g/model-egress-policy.json`)
  and can be previewed and audited. API
  keys come only from a private file or a named environment variable and are
  never logged. See [docs/ai/providers.md](docs/ai/providers.md#data-protection).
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
- **Probe headers stay with their backend.** `--<backend>-header` and
  `--<backend>-header-file` (tenant IDs, gateway credentials) go only to that
  backend's endpoint; probe clients refuse redirects. Header names must be HTTP
  tokens, client-managed and hop-by-hop headers (`Host`, `Content-Length`,
  `Transfer-Encoding`, `Connection` and similar) are refused, and values with
  CR, LF or other control characters are refused. Header files must be regular
  files, owner-private or read-only to their group (a Secret mounted 0440), and
  may not be symlinks out of their directory. Values never appear in logs,
  errors, reports or evidence; names are logged only at debug level. Probe
  endpoints may be plain http inside a cluster, so send credentials over https
  when the path leaves the cluster network.
- **External analyzers are opt-in and contained.** `--external-analyzer` and
  `--external-analyzer-exec` send only minimized evidence of the declared
  kinds, never credentials; gRPC needs a Unix socket, loopback or TLS, and a
  socket's owner (with `--external-analyzer-uid`, on Linux also the serving
  process) is checked on every connection; exec runs the owner-checked file
  it resolved, without a shell, in an empty environment and its own process
  group. Their findings are validated against the evidence sent, sanitized,
  capped, never sent to models and never select runbooks or remediation. See
  [docs/external-analyzers.md](docs/external-analyzers.md).
- **Admission enforcement is opt-in.** The Guardian webhook enforces configured
  rules for requests routed through Kubernetes admission. It is not a runtime
  firewall and does not protect against sufficiently privileged administrators.
  It authenticates callers only with `--client-ca`, and `/status` answers only
  with `--status-token-file` or a client certificate.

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
- For in-cluster installs, follow the
  [chart's production checklist](charts/k8g/README.md#production-checklist):
  pinned image digest, explicit NetworkPolicy egress, connectivity probes off,
  and the Guardian webhook's prerequisites for `failurePolicy: Fail`.

## Supply chain

`make check` runs `staticcheck`; CI also runs `govulncheck` and `make security`
(gosec with G304 excluded: K8G reads files the operator names on the command
line). `make sbom` generates a CycloneDX 1.6 SBOM from the module graph. The
release workflow signs checksums and the SBOM with keyless cosign and attaches
build provenance; no release has been published yet.

See the [threat model](docs/security/threat-model.md) for per-threat controls
and limits.
