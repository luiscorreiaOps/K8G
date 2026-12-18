# Threat model

Trust boundaries: user configuration -> credential provider -> Kubernetes API ->
untrusted observations -> minimized evidence -> analysis -> terminal/export.
Optional model calls add a loopback HTTP boundary, not an authorization boundary.

| Threat | Current control | Limit |
|---|---|---|
| Accidental Kubernetes mutation by diagnostic collection | GET-only client transport and scoped RBAC; remediation and admission enforcement are separate, explicit components | Does not constrain other clients or credentials; the optional webhook only sees requests routed through admission |
| Malicious kubeconfig executable | Exec denied unless explicitly allowed; legacy plugins denied | Allowed executable has user privileges |
| Missing permission interpreted as healthy | Per-resource partial coverage; absence rules require complete inputs | Observations remain a point-in-time sample |
| Terminal control injection | Control characters removed in text output; JSON encoding | Names and identifiers remain sensitive |
| Sensitive manifest/log leakage | Normalize allowlisted fields; omit raw messages/logs/env/Secret | Not general-purpose PII detection |
| Bundle tampering | Content hashes, strict fields, duplicates rejected, size cap | Hashes do not prove authenticity |
| Runaway collection | Page, object, evidence-byte and time budgets | API response objects are transiently decoded |
| Model prompt injection / arbitrary tool requests | Fixed prompt vocabulary; exact A/B; no executable model output | Model can still choose an unhelpful query |
| Model endpoint SSRF/redirect/proxy | Literal loopback origin only, redirects denied, proxies disabled | Loopback service itself must be trusted |
| Free-text model output / terminal injection (`--anomaly-ai-explain`) | The one capability (`local.Advisor.Explain`) that returns free text, not a strict A/B label, applies the same endpoint/transport/timeout/response-size controls as Choose; output is sanitized (control/ANSI-escape characters stripped, newlines collapsed, length capped, recognizable secret/PII shapes redacted) before ever reaching a Finding, always rendered labeled as an unverified AI note, bounded to a fixed number of calls per run (`--anomaly-ai-max-findings`), and never fed back into a later prompt or read by any deterministic decision (severity/confidence/correlation) | Sanitization is pattern-based, not a general-purpose content safety filter; a sufficiently generic-sounding bad suggestion could still be displayed as text, same residual risk as any advisory free text shown to an operator |
| Resource recreation during investigation | Fresh evidence kept separate; target UID verified; same cluster/scope required | A snapshot and later GET are not an atomic transaction |
| Retried probe exceeds request budget | Dedicated transport permits only one GET | Authentication and initial collection have separate existing controls |
| Stale event mistaken for current cause | Ten-minute event window; excluded/unknown support kept distinct | Category matches are signals, not causal proof |
| Unbounded monitoring or disk growth | Sample/time bounds; opt-in new 0700 directory, 0600 bundles and byte quota | No automatic pruning; caller owns retained run directories |
| Store path replaced or redirected | Opened os.Root, new files only, identity checks and no overwrite | Same-user filesystem compromise is not an isolation boundary |

Models, sources and runbooks cannot change policy or grant permissions. Imported
bundles are untrusted observations, never approval tokens. Multi-tenant
isolation is not provided. `internal/remediation`'s own execution audit log is
hash-chained and independently re-verifiable (`lab-remediate verify-audit`
detects gaps, duplicates or retroactively edited records) -- tamper-evident,
not tamper-proof: a party with write access to the local state directory could
still rebuild a consistent-looking chain from a chosen point forward. An
opt-in Guardian admission webhook can enforce configured rules at the
Kubernetes admission boundary; it does not intercept alternate API paths or
privileged administrators.

## Disposable-lab remediation and local read-only API

These controls exist today, scoped to one opted-in fixture
(`k8g-action-lab/scale-demo`) and one loopback diagnostic API; they are not a
general Kubernetes executor, admission controller, or Guardian.

| Threat | Current control | Limit |
|---|---|---|
| Forged or replayed approval | Ed25519 signature over operation/target/UID/resourceVersion/policy/validity; single-use durable nonce; approver key distinct from executor/verifier identities | Local filesystem key custody; not a remote HSM or quorum approval |
| Stale precondition between plan and apply | JSON Patch `test` ops on UID/resourceVersion/replicas; re-reads and re-validates policy, environment and target immediately before the live PATCH | Still not distributed-transactional; relies on Kubernetes optimistic concurrency |
| Policy revoked but approval reused | Revoke rotates policy revision/digest; any approval signed against the old digest fails `VerifyApproval` even if `enabled` is later restored | Restoring the exact old revision file would revive it; operators must not hand-edit revoked policy files |
| Executor credential reused for unrelated calls | Guard RoundTripper allowlists exact host/path/method/query/body, one dry-run and one apply, rejects impersonation headers | Guard lives in-process; a leaked raw bearer token used outside this client is not constrained |
| Oversized or runaway API responses from the cluster | Response byte cap (2 MiB) and per-connection call budget (80) in the transport guard | Not a general proxy hardening layer |
| Unsafe workload mutated by mistake | `SafeTemplate` allowlists one inert busybox fixture only; deny on GitOps/Helm/Argo/Flux labels or annotations, nonempty PDB/HPA/quota/LimitRange, or any ownership reference | Allowlist is intentionally narrow; adding new workloads requires code changes, not configuration |
| Local diagnostic API used for mutation or browser-based access | Local API exposes only GET scan/incidents/capabilities/healthz and POST investigate/plan; no approval or execute route exists; constant-time bearer check; any `Origin` header is rejected | Loopback-only; a compromised local user with filesystem access to the token file still reads diagnostics |
| Local API resource exhaustion | Fixed 2-slot concurrency budget, 2 req/s token-bucket rate limit, 4 KiB request cap, bounded timeouts, loopback-only bind enforced by literal IP check | Single-process, single-host; not a distributed rate limiter |

Validated 2026-12-08 against the live `kind-k8g-lab` cluster: a real plan was
built from live evidence, signed, dry-run validated, applied once
(`scale-demo` 1 -> 2 replicas, independently verified over six samples), a
replayed approval was denied with the nonce already consumed, and revocation
left the policy disabled with a rotated digest.

## Guardian: observation layer vs. enforcement webhook

`k8g guardian`/`watch` (observation only, never blocks) and `k8g
guardian-webhook` (a real `ValidatingAdmissionWebhook`, enforcement) are two
separate, independently scoped things -- neither is a general-purpose
Guardian or admission controller.

| Threat | Current control | Limit |
|---|---|---|
| A protected request is admitted | The default policy denies deletes of `k8g-action-lab` and `k8g-action-lab/scale-demo`; an operator-supplied file or named GuardianPolicy CRD can replace it with other validated rules | Default protection is narrow; custom policy contents and scope are the operator's responsibility, and the webhook only sees requests routed through Kubernetes admission |
| Webhook outage blocks or admits matching operations | One cluster-scoped `ValidatingWebhookConfiguration` contains one webhook and one `failurePolicy` for both configured operation/resource rules; default `Ignore` fails open, while `Fail` applies to both rules | There is no `namespaceSelector` on the webhook; policy rules narrow the default denials. With `Fail`, an outage blocks every API operation matching the configured webhook rules, including unrelated resources of those kinds |
| Forged AdmissionReview requests | HTTPS-only; Helm generates a CA and a leaf certificate scoped to the exact Service DNS name, and embeds the CA in the `ValidatingWebhookConfiguration` | Any identity able to apply/modify the `ValidatingWebhookConfiguration` or read the Secret holding the private key controls this trust boundary entirely |
| Guardian webhook pod compromise granting cluster access | Read-only root filesystem, non-root, all capabilities dropped; the ServiceAccount token is absent unless policyCRD mode is enabled, where a namespaced Role grants `get` on one named GuardianPolicy | In policyCRD mode the webhook makes authenticated Kubernetes API reads for that policy. Compromise can alter its own admission decisions; it is not the only protection |

**Validated in the local lab** 2026-12-15 with `scripts/guardian-webhook-e2e.py`,
`scripts/guardian-webhook-ha-e2e.py` and `scripts/operator-e2e.py`. The real
kind API server denied protected delete dry-runs, allowed unrelated operations,
enforced a GuardianPolicy CRD and retained last-known-good policy on invalid
updates. HA sampling, coordinated CA rotation without Pod restart, and `Ignore`
versus `Fail` outage behavior passed. The E2Es use server-side dry-run for
admission cases and do not claim production-cluster validation.
