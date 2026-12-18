# Architecture

```text
CLI -> client-go discovery + scoped paginated lists
    -> minimized versioned evidence + collection coverage
    -> owner/selector/node graph -> deterministic analyzers -> report
    -> ownership incidents + evidence timelines
    -> typed runbook -> 1..2 snapshot queries -> bounded hypothesis evaluator
                      (optional single local A/B call chooses ordering)
    -> explicit target refresh -> one GET with baseline UID and scope checks

Export -> SHA-256 checked bundle -> offline replay -> same deterministic report
Two bundles -> scope/time-checked comparison -> observed/unknown states
Bounded polling -> reports + comparison -> optional private replay bundle directory
Fresh evidence -> typed scale-up draft + preconditioned patch -> local validation
                 (no approval, server dry-run or execution)
```

Domain contracts live in `internal/domain`. Kubernetes API payloads are normalized
in `internal/collect/kubernetes`; analyzers never inspect arbitrary manifests or
execute strings. `internal/evidence` handles bounded strict JSON and exports.
`internal/graph` labels declaration-based relationships. `internal/planner` and
`internal/llm/local` implement the optional advisory investigation slice.
`internal/runbook` embeds strict typed procedures (optionally with precondition-
selected conditional variants of the same trigger, chosen from already-collected
evidence, never a model); `internal/evaluator` considers only evidence inspected
by those procedures. Hypotheses are supporting signals, not causal proof.
`internal/incidents` groups declared ownership; `internal/history` compares
explicit snapshots without treating absence as recovery.

`planner.RunAdaptive` (`investigate --adaptive`) re-ranks hypotheses after every
step and stops before spending the full step budget once the leading one is
confident enough; it widens the candidate probe set from the two typed runbook
steps (events, workload status) to three by adding a topology probe
(`internal/graph.Neighbors`: owning controller, scheduling Node, selecting
Service) and selects among them by real information gain over evidence already
collected. It also attaches a hypothesis graph (`internal/evaluator.BuildGraph`)
and the target's own blast radius (`internal/graph.CalculateBlastRadius`).
`planner.RunAdaptiveWithProbes` additionally runs any number of real,
network-backed concurrent probes (Loki/Prometheus/Tempo, see each client
package's own `Probe` adapter) alongside the sequential loop, sharing its
deadline; `internal/incidentstore` optionally supplies prior-incident knowledge
for the same fingerprint and concurrent, ownership-unrelated incidents in the
same cluster/namespace window. None of this reaches a model: the three real
backend clients and the incident store are strictly operator-configured
(CLI flags or `k8g serve` startup options), never a per-request, caller-supplied
endpoint. REST's `POST /v1/investigate` accepts the same `adaptive` request flag
plus these operator-configured options one-to-one (`k8g serve --loki-endpoint/
--prometheus-endpoint/--tempo-endpoint/--incidents-db`); MCP and A2A (which
reuses MCP's own tool registry) accept only the `adaptive` flag itself -- no
external probes, advisor or incident store, a deliberately narrower surface for
automated/external callers.

`internal/monitor.Classifier` wraps the EWMA/MAD/CUSUM restart-count detector
(`internal/anomaly`, explicitly non-ML) shared by `watch`'s own sequential
sampling and a single `investigate --baseline-file` run: one Observe() per
tracked series, against whichever baseline a prior `watch`/`investigate`
invocation persisted. A confirmed anomaly becomes a real, "medium"-confidence
Finding (`behavior.restart-count-anomalous`), never a model decision.
`investigate --anomaly-ai-explain` (requires `--llm choice`) optionally sends
that Finding's own already-computed numeric summary -- never raw metrics, a
Bundle, or an Observation -- to the configured advisor for a short free-text
note (`local.Advisor.Explain`, a new, separate capability from `Choose`'s
strict A/B/C/D decision); the response is sanitized
(`local.SanitizeExplanation`, reusing `internal/evidence.RedactLine`/`Safe`)
and attached as `Finding.AIExplanation`, always rendered labeled as an
unverified AI note and never read back into severity, confidence or any
later prompt.

`internal/monitor` runs sequential samples with a finite deadline and count budget.
`watch --trigger-on-change` opens a Kubernetes Watch per tracked resource type
(`internal/collect/kubernetes.WatchTrigger`) purely as a low-latency "something
changed" signal -- every sample's actual evidence still comes from the same
bounded List-based Collect; a watch failure (e.g. missing RBAC `watch` verb)
degrades silently to plain interval polling.
`internal/store` optionally writes validated bundles into a new private directory,
with a byte budget and rooted filesystem operations, optionally AES-256-GCM
encrypted at rest as an Evidence Vault (`internal/store/vault.go`: key
generation, rotation and integrity verification, all local, no external KMS).
It provides replay files, not an incident database, retention engine, audit
log or background agent.
Embedded report definitions in comparison/watch schemas are synchronized by
`scripts/sync-derived-schemas.py`; `make check` rejects drift.

A scan has one namespace by default, a shared object/byte budget and deadline.
RBAC failures are explicit coverage gaps. Kubernetes GET requests are enforced by
a transport guard in addition to the absence of mutation code. API requests use
client-go authentication and TLS validation. Exec auth requires explicit trust.

The Helm packaging reuses the CLI under a namespace-only ServiceAccount. The
collector and optional advisor are not separate microservices. The optional API
Deployment has only the same namespace read permissions and no mutation routes.
The separate disposable-lab executor uses dedicated executor/verifier ServiceAccounts
from explicit private kubeconfig files, never the diagnostic chart credentials.

`internal/actionplan` creates a five-minute review draft from fresh complete
evidence. Its canonical digest binds target UID/resourceVersion, source evidence,
policy version, bounded replica change, patch preconditions and remaining checks.
The strict validator rejects altered/expired/unsupported plans, including attempts
to claim authorization. A digest is integrity metadata, not a trusted approval.
The `plan` commands reuse read-only collection and cannot issue mutations.

`internal/remediation` is an explicit, narrow execution boundary. An Ed25519
approval binds the exact plan, policy revision, validity window and nonce. Persistent
nonce reservation and a target lock precede live checks; the transport allows only
identity review, fixed verifier reads, one exact dry-run patch and one exact apply.
The verifier confirms the resulting spec and sustained replica availability.
Revocation rotates policy revision and disables it. There is no automatic rollback,
arbitrary workload execution or cluster-wide admission interception.

`internal/localapi` exposes authenticated diagnostic/report/plan routes on literal
loopback, with startup-fixed scope, deadlines, body/response limits and concurrency/
rate limits. It never imports or exposes approval keys or executor credentials.
The OpenAPI description is `docs/openapi.json`; Helm API mode is reached by an
authorized port-forward and has authenticated exec readiness/liveness checks.

See [ADR 0001](adr/0001-read-only-core.md) for initial decisions.
