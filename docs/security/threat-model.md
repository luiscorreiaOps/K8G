# Threat model

Trust boundaries: user configuration -> credential provider -> Kubernetes API ->
untrusted observations -> minimized evidence -> analysis -> terminal/export.
Optional model calls add a loopback HTTP boundary, not an authorization boundary.
An opted-in hosted model provider adds an egress boundary: data leaves the
machine for a third party ([providers](../ai/providers.md#data-protection)).

## Diagnostics

| Threat | Control | Limit |
|---|---|---|
| Accidental mutation by diagnostic collection | GET-only client transport and scoped RBAC; remediation and admission enforcement are separate, explicit components | Does not constrain other clients or credentials |
| Malicious kubeconfig executable | Exec credential plugins denied unless `--allow-exec-auth`; legacy auth providers denied | An allowed executable runs with the user's privileges |
| Missing permission read as healthy | Per-resource coverage with `access-denied`/`partial` status; absence-based rules require complete inputs | A report is a point-in-time sample |
| Terminal control injection | Control characters stripped from text output; every JSON and NDJSON output (reports, `watch`, REST, MCP and A2A responses, logs) writes C1 controls, DEL and format characters such as bidirectional overrides as `\uXXXX` escapes, and `-o yaml` shows them as visible escapes | Names and identifiers remain visible |
| Credential on the command line | Credential headers (`Authorization`, `Cookie`, API keys, tokens, sessions) are refused in every `--header` and `--<backend>-header` flag and accepted only from the matching `-header-file` (0600 or 0440); `query grafana` takes its token from `--token-file` (0600 or 0440, owned by you or root; a link may resolve inside its own directory, as in a mounted Kubernetes Secret, never outside it) or `--token-env`, and an inline `--token` logs a warning | An inline `--token` still works for compatibility |
| Token sent in clear or reflected back | Every `query` backend (Prometheus, Loki, Tempo, Grafana) refuses to send a token or credential header over plain http to a non-loopback host unless declared with `--allow-plaintext-credentials` / `query.plaintextCredentials: "allowed"` (for a mesh sidecar or proxy that encrypts the traffic); flag and config must agree, `=false` / `"off"` declares it off, and the declaration is logged as a warning; backend error bodies are never echoed: the error carries the HTTP status and a reason of at most 120 bytes, control characters removed and token and header values redacted | An https proxy from the environment still sees the destination host |
| Server exposed over plain HTTP | A server with `--allow-nonloopback-bind` on a routable address needs TLS (`--tls-cert-file`) or an explicit `--allow-plaintext-listen` / `serve.plaintextListen: "allowed"` / Helm `allowPlaintextListen: true`; flag and config must agree; the declaration is logged as a warning | The declaration trusts the mesh or proxy in front |
| Hidden kubeconfig proxy | A kubeconfig `proxy-url` is named (host and port only) in one startup log line and in `doctor` | The proxy is still followed, as kubectl does |
| Slow notification destination stalling `watch` | Outbox drains run in the background, one at a time, within one sampling interval; destinations drain concurrently (at most 4), each in order and stopped at its first failure, then backed off (interval doubling, at most 5 min); a send the interval cuts off counts as a failed attempt only when it started with at least half the interval left, so a destination served late is not dead-lettered; when `watch` ends, a pass skipped because the previous one still ran is made once more, and rows left queued are reported with a warning; on SIGINT/SIGTERM a running pass gets 10 s, then its rows stay queued without an attempt; one log line per destination, never its URL, which is also kept out of the stored error | Backoff is per process: a restart tries at once |
| Sensitive data leakage | Allowlisted normalized fields; raw logs, Event messages, env and Secret data omitted | Not general-purpose PII detection |
| Bundle tampering | Content hashes, strict decoding, duplicate rejection, size cap, nesting refused past 64 levels | Hashes do not prove authenticity |
| Runaway collection | Page, object, byte and time budgets | API responses are decoded transiently |
| Model prompt injection or tool requests | Fixed prompt vocabulary, exact A/B answers, no executable model output | A model can still pick an unhelpful query |
| Model endpoint SSRF, redirect or proxy | Literal loopback origin, redirects denied, proxies disabled | The loopback service must be trusted |
| Accidental data egress to a hosted model provider | Per-run consent (`--model-allow-external`); one guard on every chat and embedding request to a non-loopback endpoint, hosted or declared on-premises, so the on-premises flags cannot bypass it (a known hosted host under them only gets a clearer error); namespace and resource names pseudonymized by default; organization egress policy (provider/host allowlists applied to every non-loopback endpoint, `allowExternal: false` admitting only hosts the policy names, denied namespaces, byte limits) merged most-restrictive and failing closed; `models egress-preview` and `--model-egress-dry-run` | Rule IDs, kinds, counters and runbook text still leave the machine; the provider's retention terms apply |
| Secrets in hosted model prompts | Collection never stores Secrets, env, logs or Event messages; outbound DLP redacts or blocks key, token, credential, e-mail and IP shapes in every prompt and embedding input | Pattern-based; novel secret formats in runbook text can pass |
| Model API key leakage | Key only from a 0600 file or a named environment variable, never a flag value; redacted in formatting, errors and logs; excluded from cache keys, telemetry, datasets, previews and audit; provider error bodies never echoed | A key in the environment is visible to same-user processes |
| Hosted provider unavailability, rate limits or cost | Bounded retry honouring `Retry-After` (at most 5 s); default hosted budgets of 20 requests/min, 200k tokens/h and 10 min of model time/h; response size caps; deterministic fallback | Budgets are per process |
| Untraceable egress | `--model-egress-audit` 0600 append-only JSONL (provider, host, model, task, bytes, SHA-256, DLP counts, status), never the payload or key; one log summary per run, each attempt at debug level; `doctor` egress posture | The audit file is as trustworthy as the user account |
| A2A push URL aimed at internal services (SSRF) | https to public addresses only, re-checked on the resolved IP at connect time; no proxy, no redirects; operator allowlist for internal receivers | An allowed host is trusted entirely |
| Notification or OIDC endpoint downgraded or redirected | Slack, Teams, Jira, ServiceNow, PagerDuty and OIDC require https (loopback excepted); no client follows redirects; ServiceNow error text is shown with the credentials redacted | The operator-configured endpoint is trusted |
| Free-text model output (`--anomaly-ai-explain`) | Same transport limits as A/B calls; output sanitized (control characters, length, secret shapes), then dropped whole by a grounding check when it cites a URL or host absent from the prompts, suggests a mutating `kubectl`/`oc`/`helm` command, a host command or shell syntax, or carries HTML or markdown link markup (terminal escapes removed and NFKC folding first); labeled as unverified, capped per run and never fed back into decisions | Sanitization and grounding are pattern-based |
| Object recreated during investigation | Target UID verified; same cluster and scope required | A snapshot and a later GET are not atomic |
| Stale event mistaken for a current cause | Ten-minute event window; unknown support kept distinct | Event categories are signals, not proof |
| Unbounded monitoring or disk growth | Sample and time bounds; opt-in 0700 directory, 0600 files and byte quota; `watch --store-keep N` retains only the newest bundles | Retention covers one run directory; older runs need `k8g store prune` |
| Configuration or token file planted or edited by another account | `--config` must be a regular file owned by you or root and not writable by group or others (it declares learned pack signing and the context); server token files must also be owned by you or root; `incidents export --out` creates a new 0600 file and never follows or replaces an existing path | Same-user processes can still edit both |
| Store path replaced or redirected | `os.Root`, new files only, identity checks, no overwrite | Same-user filesystem compromise is out of scope |
| Incident database read or changed by other accounts | `--db` file created 0600 whatever the umask; an existing file open to group or others is made private with its `-wal` and `-shm` files, a non-regular one is refused, and so is a `file:` path SQLite would read as a URI naming another file; a negative or newer schema version is refused | Same-user processes can read and write it |
| External analyzer impersonated or its program swapped | Unix socket checked on every connection: a socket, not a symlink, owned by the UID declared with `--external-analyzer-uid` (or you or root); on Linux the serving process must have the declared UID too (SO_PEERCRED), otherwise the socket's directory must be safe from other accounts; the chart gives each sidecar its own UID and socket emptyDir; only the analyzer named `learned` may add routine context; exec runs the resolved file it checked, after every directory up to `/` proved safe from other accounts, in a process group killed when the call returns | Root, or an account running as the declared UID, can still serve the socket; outside Linux only the socket file's owner is checked |
| Forged severity from an external analyzer or local rule pages people (a fabricated critical finding) | Advisory findings (`ext.*`, `local.*`) keep their own severity in reports, marked `advisory`, but an incident's severity comes from its built-in findings; an incident made only of advisory findings is at most `warning`, and `--fail-on critical`, metrics by severity and ranking priors count an advisory finding at most as `warning`. So notifications, the outbox, the incidents database and MCP/A2A incident outputs cannot be escalated by them. Only an explicit `--external-analyzer-max-severity critical` (flag, `--config` or Helm; a conflict between flag and file stops the run) lifts the cap; it is part of the run, never read from a report or bundle ([external analyzers](../external-analyzers.md#severity-of-advisory-findings)) | An advisory `warning` still makes a `warning` incident of its own and trips `--fail-on warning`; the declared critical cap trusts every configured analyzer equally |
| Runbook text planted or changed by another account (prompt injection through `--runbooks-path` or `docs index --path`) | The runbook directory is trusted configuration like a local rules file: not a symbolic link, and it, its subdirectories and its Markdown files owned by you or root and not writable by group or others, checked by `docs index`, `docs search`, `docs find-entity`, `docs eval`, the reindex webhook, `investigate`, `mcp`, `mcp serve-http` and `a2a-serve`; symlinked Markdown is refused and symlinked directories are not followed; files are reopened and compared before they are read; runbook passages are labelled untrusted reference text | Same-user processes, root and the directory's parents are trusted; text already indexed stays in the `--db` file until the next `docs index` |
| Secrets in operational logs | Logs carry destination names, request method and path (never query strings, headers or bodies) and credential types, never their values | Upstream error text is logged as received |
| External telemetry backend unavailable or slow | Bounded probes; failures become report limitations, never a failed run | Missing metrics are not proof of health |
| Learned ranking poisoned by feedback (`--ranking`) | Opt-in; scores reorder only, never change severity, hide findings or trigger actions; per-incident caps; one actor capped at half of the operator label weight, and actors first seen within `--burst-window` (24 h) together at half of the earlier actors' weight; a passing candidate is held for a person to promote when more operator labels arrived in that window than before it or 3 or more actors gave their first label in it; optional `--min-actors`/`--min-sources` gates; actor names limited to ASCII letters, digits and `._@:+-/=`, with the operating-system user recorded beside them; stored weights never above their source's; operator labels override implicit ones, bounded learning rate and weights, champion/challenger gates on a time-ordered holdout, rollback ([ranking](../ai/ranking.md#label-provenance)) | Actor names are claims. A patient insider who labels slowly under one name, or a single new actor on a database with no labels yet, is not held. Within the caps, labels still move the order inside a severity |
| Learned ranking state edited in the `--db` file (models, labels, lifecycle) | Append-only, SHA-256 hash-chained ranking event log in the database (labels, trained versions, promotions, forced promotions, rollbacks, with actor, operating-system user, time and reason); every command that ranks checks the chain, that each model row matches the hash its event recorded, and that exactly the version the log says is active is active. A state that does not verify is refused with a warning and the severity prior scores instead; training, promotion and rollback refuse it; labels with no event or a changed content never train; model weights reject repeated keys, unknown or missing features and non-finite or out-of-bound numbers; `ranking recover` records an explicit new baseline. Optional HMAC-SHA256 over every event with a key file kept outside the database (`--ranking-event-key`, off by default, declared in flag or `--config`) ([ranking](../ai/ranking.md#integrity)) | Without a key, someone who can rewrite the whole file can recompute the whole chain and forge history. With a key, replacing the file with an older copy of itself, or deleting ranking rows, is not prevented: it can only return ranking to an earlier state or to the prior. Incident rows are observations and are not covered |

Models, sources and runbooks cannot change policy or grant permissions. Imported
bundles are untrusted observations, never approvals. Multi-tenant isolation is
not provided.

## Remediation and local API

Remediation supports a fixed allowlist of signed, policy-bound operations
against explicitly configured targets (see
[remediation operations](../remediation-operations.md)).

| Threat | Control | Limit |
|---|---|---|
| Forged or replayed approval | Ed25519 signature over operation, target, UID, resourceVersion, policy and validity; single-use durable nonce; approver key separate from executor and verifier | The approver key is a local file unless an external signer is configured |
| Approval key stolen from the approver's host | Optional external signer: the key stays in Vault Transit, AWS or Google Cloud KMS or a PKCS#11 HSM; K8G runs an absolute-path argv (no shell) with a timeout and 1 KiB output cap and verifies every returned signature against the configured, policy-trusted public key; errors never carry the command's output | Whoever can invoke the backend with the signer's credentials can still sign; scope them to the one key and the sign operation |
| One approver (or one stolen key) authorizes a change alone | Optional quorum: `requiredApprovals` distinct keys from the policy's trusted set must sign the identical payload; duplicate, untrusted, extra or invalid signatures reject the whole approval; every approver key ID is in the audit record; quorum policies cannot declare automatic remediation | Distinct keys, not distinct people: key distribution is the operator's responsibility |
| Break-glass used to skip review | Separate break-glass key and mandatory reason; under a quorum it counts as one signature and needs approver co-signatures unless the policy sets `breakGlassBypassesQuorum` | With the bypass, one break-glass key suffices again; protect it accordingly |
| Stale precondition between plan and apply | JSON Patch `test` on UID, resourceVersion and replicas; policy, environment and target re-validated right before the PATCH | Relies on Kubernetes optimistic concurrency |
| Revoked policy reused | Revocation rotates the policy revision; approvals for the old digest fail | Restoring an old policy file by hand would revive it |
| Executor credential reused for other calls | Transport guard allowlists exact host, path, method, query and body: one dry-run, one apply; impersonation rejected | A leaked raw token used outside this client is not constrained |
| Execution aimed at the wrong cluster | Credentials must be private files with ServiceAccount bearer tokens, verified TLS and an explicit CA; the API server must be loopback unless its exact host is named with `--allow-remote-endpoint`; the target namespace must carry `k8g.io/action-lab=true` and restricted Pod Security, and the lab Node is verified | The operator choosing the remote host is trusted |
| Oversized API responses | 2 MiB response cap and 80-call budget per connection | Not a general proxy hardening layer |
| Unsafe workload mutated | Template allowlist; deny on GitOps/Helm/Argo/Flux ownership, PDB, HPA (other than the `raise-hpa-max` target itself), quota, LimitRange or owner references | Adding workloads requires code changes |
| Tampered execution audit | Hash-chained records plus a head anchor (`audit-head.json`: record count and last hash, rewritten atomically, 0600, on every append); `lab-remediate verify-audit` detects records edited, reordered, duplicated or removed from the middle or the end, and a deleted anchor; `Audit` refuses to append to a log that no longer matches its anchor, comparing the anchored record even when the log is one record past it; `lab-remediate adopt-audit-head` anchors a state directory older than the anchor only after its whole chain verifies, and is itself an audited record; an optional signed audit sink copies each record off the host before the step it records proceeds, and is required when remediation reaches a non-loopback API server unless declared off (`--require-audit-sink`, `remediation.requireAuditSink`, `operator.auditSink.required`) | Local records are tamper-evident only: whoever can write every file in the state directory can rewrite records and anchor consistently. Only the external sink is a witness; tamper-proof retention depends on the receiver (for example S3 Object Lock) |
| Unattributed changes | Every execution and administration record (`suspend`, `resume`, `revoke`, the gateway's automatic suspension) is in the hash chain with `requestedBy`: `local:<user>@<host> uid=<uid>` from the CLI, `gateway:<identity>` from the execution gateway, `operator:RemediationPlan <ns>/<name> uid=<uid>` from the operator; approver key IDs identify who signed | `requestedBy` is attribution, not proof: the local user can claim another name. The creator of a `RemediationPlan` is in the API server's audit log, matched by the UID |
| Lab policy widened by its own holder | `init` writes `cluster-guard.yaml`: an executor Role limited to `patch` on each target by `resourceNames`, and a ValidatingAdmissionPolicy matched on the executor's username that refuses every write except an update of a target confined to what that target's declared operations change, within their bounds. Applied once by a cluster administrator, it is enforced by the API server for every client, K8G or not. `execute`, `preflight`, `auto-run`, the gateway and the operator check before acting that the guard applied is the one the policy needs (required for non-loopback API servers unless declared off: `--require-cluster-guard`, `remediation.requireClusterGuard`, `operator.clusterGuard.required`) | `policy.json` is still not a boundary: its holder can widen it, but the API server refuses the widened changes until someone with RBAC and admission-policy write access applies the new guard. The pre-execution check is defense in depth and a clear error, not the boundary (whoever controls the host can declare it off). Without the guard applied, the executor Role is the only limit. See [cluster guard for the executor](#cluster-guard-for-the-executor) |
| Local API used for mutation or from a browser | Only read and plan routes; constant-time bearer check; any `Origin` header rejected | A local user who can read the token file can read diagnostics |
| Plan or investigation aimed at another namespace | A `RemediationPlan` or `Investigation` targets only its own namespace: another `spec.target.namespace`, a plan outside its policy's namespace or a snapshot of another namespace is refused before anything is collected or drafted (`TargetNamespaceMismatch`, `PolicyNamespaceMismatch`); targets resolve by namespace, kind and name; an `Investigation` sees only its namespace and cluster-scoped objects | Whoever can create a `RemediationPlan` in the policy's namespace can trigger its pre-approved actions |
| Local API exhaustion | 2-slot concurrency, 2 req/s rate limit, 4 KiB request cap, timeouts, literal loopback bind; every refusal and timeout is logged as a rate-limited warning | Single-process limiter |

## Guardian

`k8g guardian` and `watch` observe only and never block. `k8g guardian-webhook`
is a validating admission webhook that enforces configured rules.

| Threat | Control | Limit |
|---|---|---|
| Protected request admitted | Versioned policy from a file or `GuardianPolicy` CRD; invalid updates keep the last good policy | Policy scope is the operator's responsibility; only admission traffic is seen |
| Webhook outage | One webhook with one `failurePolicy`; default `Ignore` fails open; the chart refuses `Fail` with fewer than two replicas and adds a PodDisruptionBudget from two replicas on | With `Fail`, an outage blocks every matching request |
| Forged AdmissionReview | HTTPS only; a chart-generated or cert-manager-issued certificate for the exact Service DNS name, reloaded on renewal; optional `--client-ca` refuses reviews without a verified client certificate; decision-log lines record `remoteAddr` and `clientAuthenticated`; `/status` needs `--status-token-file` or `--client-ca` | Whoever can edit the webhook configuration or read its key Secret controls this boundary; without `--client-ca` forged reviews reach the decision log (marked unauthenticated) |
| Slow or oversized clients starving the webhook | Body read before an in-flight slot under a 2 s deadline and 1 MiB cap; bytes received are charged to a small-body lane (up to 64 KiB each: 4 MiB total, 512 KiB per source IP) or a large-body lane (8 MiB, 3 MiB per source IP), so stalled large bodies cannot crowd out ordinary reviews; 2 s header timeout | Unauthenticated callers from many source IPs stalling many small bodies (about 64 connections renewed every 2 s) can still exhaust the small lane; the resulting `429` fails open under `failurePolicy: Ignore`. The chart leaves port 8443 open to any Pod by default: set `networkPolicy.guardianWebhookFrom`, use `--client-ca` where the control plane can present a certificate, or accept `Fail` |
| Planted or redirected watch checkpoint | Default checkpoint in a private 0700 state directory keyed by the log's path hash; written through an exclusive random temp file and rename; a symlinked, foreign-owned or group/other-writable checkpoint is replaced at startup (the log is re-read from the start); a checkpoint directory others can write without the sticky bit is refused | A re-read after a replaced checkpoint re-emits old signals; a planted file that cannot be replaced (another user's file in a sticky shared directory) stops the watch at startup with exit 2; on non-unix platforms only the symlink and regular-file checks apply |
| Webhook Pod compromise | Read-only root filesystem, non-root, no capabilities; no API token unless CRD policy mode, which reads one named object | A compromised Pod can alter its own admission decisions |
| Audit, Falco or Tetragon input abuse | Bounded readers (bytes and events); malformed lines rejected except a trailing partial line; observation-only output | Signals are leads for review, not verdicts |

Covered by end-to-end tests on a local kind cluster and validated on Amazon EKS
(admission via server-side dry-run, leader failover, signed remediation with a
remote-endpoint opt-in, audit input exported from CloudWatch Logs).

## Cluster guard for the executor

Implemented. Validated against a disposable kind cluster first without it:
a user who holds the lab directory and the executor kubeconfig widened
`restart` to `restart,scale:1:3` with a fresh `lab-remediate init`, signed
with the new approver key and the scale was applied and verified. The same
token also patched `spec.replicas` and the container image directly, with
no K8G involved. So a check of the local policy, even one anchored in the
cluster, cannot be the fix: the attacker does not need K8G at all.

The boundary is in the API server, keyed on the executor's username.
`lab-remediate init` writes `cluster-guard.yaml` (0600) next to
`policy.json`; a cluster administrator applies it once, in place of the
executor Role they wrote by hand:

- **Role from the policy.** Only `patch` on each target's resource, with
  `resourceNames` per target. Adding a target needs someone who can write
  RBAC.
- **ValidatingAdmissionPolicy and binding** (`failurePolicy: Fail`,
  `validationActions: [Deny]`), with a `matchCondition` on
  `request.userInfo.username == 'system:serviceaccount:<ns>:executor'` and
  matching every resource and operation except the identity review APIs.
  The first validation lets the executor only `UPDATE` (no subresource)
  one of its targets in the lab namespace; then one validation per target
  allows only the change of one of its declared operations, with
  everything else on the object (metadata except the fields the API server
  maintains, other spec fields, other containers, other container fields)
  compared as whole maps, so it is equal. Each operation has its own CEL
  rule, with the same bounds the policy and the planner use (replica
  bounds, `failureThreshold` up to 10, memory up to 4Gi, CPU up to 8).
- **Verifier read access** to that policy and binding by name, for the
  pre-execution check.

Results on a real API server (`scripts/cluster-guard-e2e.py`, kind,
Kubernetes 1.37): every operation's legitimate change passes as the
executor; the same change past its bound, combined with another field, on a
target that does not declare it, or any other field (image, command, env,
ServiceAccount, labels, annotations, strategy, HPA minimum or scale
target) is refused with `k8g cluster guard: <Kind>/<name> allows only ...`;
with RBAC widened to delete, create and the `scale` subresource, every such
request is still refused by the admission policy. Through K8G, the widened
`scale` is refused at the server-side dry-run (exit 4, nothing changed); a
target outside the Role is refused by RBAC; a normal `restart` still
verifies.

The pre-execution check compares the live policy and binding with the ones
the policy generates: the digest annotation, and the enforcing fields
(match conditions, rules, selectors, validations, failure policy, binding
actions). A missing, unreadable, edited, audit-only or narrowed guard, or
one generated for another policy, stops the run at stage `cluster-guard`
before any write. That check is defense in depth and gives a clear error;
it is not the boundary, since whoever controls the host can declare it
off. The admission policy and the Role are the boundary.

Remaining limits: a cluster administrator (or anyone who can edit
admission policies, RBAC or the executor's ServiceAccount) can still
weaken the guard; that is outside what K8G can defend. A rollback to a
value outside the declared bounds is refused by the guard. The admission
policy needs Kubernetes 1.30 or later.

