# Threat model

Trust boundaries: user configuration -> credential provider -> Kubernetes API ->
untrusted observations -> minimized evidence -> analysis -> terminal/export.
Optional model calls add a loopback HTTP boundary, not an authorization boundary.

| Threat | Current control | Limit |
|---|---|---|
| Accidental Kubernetes mutation | No mutation commands; GET-only client transport; namespace RBAC | Does not control direct external clients |
| Malicious kubeconfig executable | Exec denied unless explicitly allowed; legacy plugins denied | Allowed executable has user privileges |
| Missing permission interpreted as healthy | Per-resource partial coverage; absence rules require complete inputs | Observations remain a point-in-time sample |
| Terminal control injection | Control characters removed in text output; JSON encoding | Names and identifiers remain sensitive |
| Sensitive manifest/log leakage | Normalize allowlisted fields; omit raw messages/logs/env/Secret | Not general-purpose PII detection |
| Bundle tampering | Content hashes, strict fields, duplicates rejected, size cap | Hashes do not prove authenticity |
| Runaway collection | Page, object, evidence-byte and time budgets | API response objects are transiently decoded |
| Model prompt injection / arbitrary tool requests | Fixed prompt vocabulary; exact A/B; no executable model output | Model can still choose an unhelpful query |
| Model endpoint SSRF/redirect/proxy | Literal loopback origin only, redirects denied, proxies disabled | Loopback service itself must be trusted |
| Resource recreation during investigation | Fresh evidence kept separate; target UID verified; same cluster/scope required | A snapshot and later GET are not an atomic transaction |
| Retried probe exceeds request budget | Dedicated transport permits only one GET | Authentication and initial collection have separate existing controls |
| Stale event mistaken for current cause | Ten-minute event window; excluded/unknown support kept distinct | Category matches are signals, not causal proof |
| Unbounded monitoring or disk growth | Sample/time bounds; opt-in new 0700 directory, 0600 bundles and byte quota | No automatic pruning; caller owns retained run directories |
| Store path replaced or redirected | Opened os.Root, new files only, identity checks and no overwrite | Same-user filesystem compromise is not an isolation boundary |

Models, sources and runbooks cannot change policy or grant permissions. Imported
bundles are untrusted observations, never approval tokens. Durable audit, tenancy,
and runtime enforcement remain later work, not current controls.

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
left the policy disabled with a rotated digest. See `ROADMAP.md` for the exact
artifacts and audit trail.

## Guardian: observation layer vs. enforcement webhook

`k8g guardian`/`watch` (observation only, never blocks) and `k8g
guardian-webhook` (a real `ValidatingAdmissionWebhook`, enforcement) are two
separate, independently scoped things -- neither is a general-purpose
Guardian or admission controller.

| Threat | Current control | Limit |
|---|---|---|
| Disposable-lab namespace or its scale-demo Deployment deleted by any client with delete RBAC | `guardian-webhook`'s handler unconditionally denies exactly these two deletes; protected scope is fixed in Go source, not a flag/value a deployer can widen or narrow | A client with cluster-admin that first deletes the `ValidatingWebhookConfiguration` itself bypasses this; the webhook does not protect itself |
| Webhook outage blocking unrelated cluster operations | Two independently configured `webhooks` entries: the (necessarily cluster-wide, since Namespace has no namespace to select on) namespace-delete rule uses `failurePolicy: Ignore`; the Deployment-delete rule is scoped via `namespaceSelector` to only `k8g-action-lab` and uses `failurePolicy: Fail`, so an outage's blast radius is contained to that one disposable namespace | If the webhook is down, deleting the protected namespace itself is **not** denied (deliberate non-disruption tradeoff); this is not a substitute for RBAC |
| Forged AdmissionReview requests | HTTPS-only, server certificate is a freshly generated self-signed leaf scoped to the exact Service DNS name; the API server validates it against the `caBundle` embedded in the `ValidatingWebhookConfiguration` at registration time | Any identity able to apply/modify the `ValidatingWebhookConfiguration` or read the Secret holding the private key controls this trust boundary entirely |
| Guardian webhook pod compromise granting cluster access | No ServiceAccount token mounted (`automountServiceAccountToken: false`), read-only root filesystem, non-root, all capabilities dropped, no outbound calls made by the handler at all (it only ever responds to inbound AdmissionReview requests) | Compromise could still flip its own `allowed` decisions (i.e. stop protecting), which is exactly the scope it has by design -- it was never relied on as the only protection |

**Validated for real** 2026-12-08 against `kind-k8g-lab`: deployed via
`scripts/lab-guardian-webhook-setup.py` (Deployment/Service applied directly;
the cluster-scoped `ValidatingWebhookConfiguration` itself required a human to
apply it, by this session's own tooling's design -- registering cluster-wide
admission control is treated as exactly the kind of action that needs
explicit sign-off before touching a real cluster). `kubectl delete namespace
k8g-action-lab` and `kubectl delete deployment scale-demo -n k8g-action-lab`
were both denied with the expected `403` message; creating/deleting an
unrelated namespace and labeling (not deleting) the protected Deployment both
succeeded; the disposable-lab remediation and Helm API E2E scripts both still
passed with the webhook active (they only ever PATCH, never DELETE, the
protected Deployment).
