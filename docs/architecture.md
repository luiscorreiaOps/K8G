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
`internal/runbook` embeds strict typed procedures; `internal/evaluator` considers
only evidence inspected by those procedures. Hypotheses are supporting signals,
not causal proof. `internal/incidents` groups declared ownership; `internal/history`
compares explicit snapshots without treating absence as recovery.

`internal/monitor` runs sequential samples with a finite deadline and count budget.
`watch --trigger-on-change` opens a Kubernetes Watch per tracked resource type
(`internal/collect/kubernetes.WatchTrigger`) purely as a low-latency "something
changed" signal -- every sample's actual evidence still comes from the same
bounded List-based Collect; a watch failure (e.g. missing RBAC `watch` verb)
degrades silently to plain interval polling.
`internal/store` optionally writes validated bundles into a new private directory,
with a byte budget and rooted filesystem operations. It provides replay files,
not an incident database, retention engine, encrypted audit log or background agent.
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

See [ADR 0001](adr/0001-read-only-core.md) for initial decisions and
[ROADMAP.md](../ROADMAP.md) for current delivery status and validation evidence.
