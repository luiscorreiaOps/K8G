# Architecture

K8G is a single Go binary (`k8g`) plus an optional controller (`k8g-operator`).
Every command builds on one read-only pipeline: collect, minimize, analyze,
report.

```text
kubeconfig / in-cluster SA
  -> client-go discovery + paginated, budgeted GET-only lists
  -> normalized, minimized evidence + per-resource coverage
  -> topology graph (owners, selectors, nodes, volumes, ingress)
  -> deterministic analyzers -> findings
  -> incidents (grouped by ownership) + timelines
  -> investigation: typed runbook -> bounded evidence queries -> ranked hypotheses
       optional: Loki / Prometheus / Tempo / Jaeger / Elasticsearch probes,
                 prior incidents, hybrid runbook retrieval,
                 local model with knowledge pack (advisory)
  -> optional learned priority (ranking model, never changes severity)
  -> report (text / JSON), export bundle, metrics, alerts

export -> SHA-256 checked bundle -> offline replay (same report) / compare
plan   -> review-only draft -> signed approval -> guarded dry-run + apply -> verification
       -> hash-chained audit record per step (optionally shipped to an external sink)
```

## Packages

| Area | Packages | Responsibility |
|---|---|---|
| Contracts | `domain`, `config`, `schemas/` | Versioned bundle, report, plan and watch types (JSON Schema `v1alpha1`); the config file |
| Collection | `collect/kubernetes`, `cloudcontext` | Discovery, pagination, budgets, GET-only transport, normalization of allowlisted fields |
| Evidence | `evidence`, `store` | Strict bounded JSON, integrity hashes, exports, optional AES-256-GCM vault |
| Analysis | `graph`, `analyzers`, `incidents`, `history`, `netreach`, `rbacauth` | Relationship graph, rule-based findings, incident grouping, snapshot comparison, NetworkPolicy reachability and effective RBAC from evidence |
| Extension | `extanalyzer`, `proto/` | Validated findings from [external analyzers](external-analyzers.md) over gRPC or exec |
| Investigation | `runbook`, `planner`, `evaluator`, `llm/local`, `runbookdocs`, `incidentstore` | Typed runbooks, adaptive ranking, hypothesis graph, advisory model, runbook index, prior incidents |
| Telemetry | `observability/{prometheus,loki,tempo,jaeger,elasticsearch,grafana}`, `telemetryprobes`, `metricsprobe`, `tracegraph`, `podlogs`, `connectivity` | Read-only query clients, target-to-query mapping, saturation probe, container logs, opt-in connectivity probes |
| Monitoring | `monitor`, `anomaly` | Bounded polling, Watch-triggered sampling, EWMA/MAD/CUSUM and multivariate detectors |
| SRE | `sre` | The one place for SRE logic: incident case states, episodes and response-time metrics ([SRE](sre.md)) |
| AI | `knowledge`, `rag`, `ranking`, `aidataset`, `aieval` | Knowledge pack and prompt templates, hybrid BM25/embedding retrieval, continuously trained priority model, fine-tuning dataset export, model evaluation gate |
| Guardian | `guardian`, `guardianwebhook` | Audit/Falco/Tetragon observation, correlation, admission webhook |
| Remediation | `actionplan`, `remediation`, `execgateway`, `gitops` | Plans, signed execution, audit chain, execution gateway, GitOps pull requests |
| Interfaces | `cli`, `localapi`, `mcp`, `a2a`, `metrics`, `*webhook`, `notify`, `operator` | Commands, REST, MCP (stdio and HTTP), A2A JSON-RPC, Prometheus export, inbound webhooks, outbound notifications, CRD controllers |
| Runtime | `logx`, `servetls`, `oidc`, `k8sauth`, `telemetry` | Operational logs, TLS and mTLS with hot reload, OIDC and ServiceAccount authentication, OpenTelemetry self-tracing |

## Design decisions

**Read-only by construction.** Diagnostic clients wrap the transport so any
method other than GET fails, in addition to scoped RBAC. Mutation code lives
only in `remediation`, behind its own credentials and guard.

**Coverage is explicit.** Every listed resource records `complete`, `partial`
(with a reason such as `access-denied` or `object-budget-exhausted`) or
`unavailable` (for example `not-discovered` when a CRD is absent).
Rules that depend on absence ("no Service selects this Pod") require complete
inputs, so a missing permission never looks like a healthy cluster.

**Minimized evidence.** Only allowlisted status fields and references are
stored: no manifests, environment, commands, log text, Event messages or Secret
data. Bundles are hashed and can be replayed offline to the same report.

**Deterministic first.** Findings come from rules over evidence. Hypotheses are
ranked signals with their supporting evidence, never presented as causal proof.
The optional model only chooses between fixed options (A–D or ABSTAIN), or
writes a sanitized note labeled as unverified; it cannot change severity or
authorize anything.

**Recent changes are timing, not cause.** `investigate` lists what changed on
the target's ownership root (for example the Deployment of an investigated
Pod) and what it depends on in a window before the first failure signal
(`--changes-window`, 1m to 24h, default 30m). The first failure signal is the
earliest failure condition transition or failure Event of a warning or
critical finding in that scope. Changes come from collected fields only:
ReplicaSet creation with its revision and template image hashes (an image
change is named per container, never by tag), `ScalingReplicaSet`,
`SuccessfulRescale`, Node cordon, readiness and pressure transitions, Pod
evictions and kills with container names and restart counts, and the
Ready transitions and apply events of a Flux Kustomization or HelmRelease
whose ownership labels the root carries. ConfigMap and Secret content is never
read. The view is labeled as reconstructed from collected evidence; it states
partial or denied coverage, dependencies that were not collected and Events
older than the oldest collected one, so an empty list is never "nothing
changed". The `change.preceded-failure` rule (info, confidence by proximity:
high up to 5m, medium up to 15m) and a `recent-change` hypothesis capped below
probable cause read the same evidence with a fixed 30m window, so `scan`,
`watch` and MCP report it too; the MCP `investigate` tool also returns the
view. A Node
change or Pod disruption lowers `workload.unavailable`, `pod.pending`,
`pod.unschedulable` and `pod.not-ready` to medium confidence as possible
rescheduling.

**Learned parts are gated by evaluation.** The model's domain base is a
versioned knowledge pack in the prompt, so it works with any model; a
fine-tuned adapter is accepted only if `k8g ai eval` shows it beats its base.
Hybrid retrieval falls back to BM25 when no embedding server answers. The
ranking model starts from weights that reproduce severity order, and a
retrained version replaces the active one only when it has enough labels and
does not score worse on a time-ordered holdout. See [docs/ai](ai/).
A hosted model provider is reached only through one egress guard
(consent, pseudonyms, DLP, policy, audit) in `llm/local`; see
[providers](ai/providers.md).

**Platform-agnostic telemetry.** Probes adapt to what the backend exposes rather
than assuming one convention:

- Loki: discovers which stream labels are indexed (`namespace`/`pod`,
  `k8s_namespace_name`/`k8s_pod_name`, and other common pairs) and uses range
  queries, which Loki 3.x requires.
- Prometheus: matches cAdvisor, kube-state-metrics and OpenTelemetry metric
  conventions in one query; Mimir and Thanos work through their
  Prometheus-compatible prefix.
- Tempo/Jaeger: query OpenTelemetry resource attributes (`k8s.deployment.name`,
  `k8s.pod.name`) or `service.name`.
- Workload names map to Pod-name patterns per controller (Deployment,
  StatefulSet, CronJob, and so on).

A probe failure becomes a report limitation, never a failed run.

**Bounded by default.** Collection has object and page budgets; servers have
rate limits, concurrency slots, request size caps and timeouts; in-memory
tables (MCP sessions, per-source rate windows, deduplication keys) have fixed
ceilings; `watch --store-keep` caps saved evidence. Outbound clients never
follow redirects, and URLs that carry credentials must use https.

**State.** MCP HTTP sessions (at most 1024, 30-minute idle expiry) and A2A
tasks (at most 256 kept, 4 running, about one accepted a second; a refused
`SendMessage` is error -32000 and accepts nothing) live in process memory: a
restart ends them and clients start again, so
each runs as one instance or behind sticky sessions. The incidents database
is SQLite in WAL mode with a 5-second busy timeout, so `watch` and CLI
commands can share one file on a local filesystem; copy it together with its
`-wal` and `-shm` files, or while no process has it open. It is created 0600,
and an existing file open to group or others is made private. `k8g db export`
writes a consistent copy even while `watch` runs, and `db import` restores it
into a new file. `db size` shows its size and `db trim` deletes the oldest
history; `watch --db-max-bytes` trims on its own when the file nears that size
or the disk is full, so real-time work never stops. Open incidents, pending
notifications, remediation records and the append-only case log
([SRE](sre.md)) are always kept; the case log is not counted in the budget,
and when it alone exceeds `--db-max-bytes`, `watch` trims nothing else and
warns once. `db reset` empties the
file after offering a backup, and asks first unless `--yes` is given.

**Scope.** `-n` takes one namespace or a comma-separated list of up to 50,
each listed separately with the same RBAC a single namespace needs; a list
that cannot be read completely shows in the coverage table and in a warning.
`-A` lists every namespace.

**Operational logs.** Every long-running mode logs through one logger
(`logx`): a `===` banner with the effective configuration, one line per event
with level and component, a `---` marker when shutdown starts and a closing
line with the uptime. Whenever a limit refuses work, a timeout cuts it short or
a request is rejected, a warning names the limit and how to raise it; repeated
warnings collapse to one per minute with a count. Secrets, URLs with tokens and
request bodies are never logged. Control and format characters (escape
sequences, bidirectional overrides) appear as escapes in both formats, so text
from a request cannot drive the terminal showing the log. `--log-format json`
serves log pipelines, and the operator routes controller-runtime and client-go
through the same logger.

**Kubernetes-version tolerance.** Analyzers rely on stable fields and handle
differences between versions and distributions, for example crash loops
reported as `terminated` without a `CrashLoopBackOff` waiting reason, Events
that regard cluster-scoped custom resources (Karpenter NodeClaims),
`WaitForFirstConsumer` storage classes, ALB Ingress action backends and
short-lived mesh certificates.

**Node lifecycle signals.** `node.interruption` and `pod.node-disrupting`
recognise what each platform actually writes to the cluster, with
platform-specific next steps:

- EKS: Karpenter disruption taints and interruption events on Nodes and
  NodeClaims, and AWS Node Termination Handler taints and events.
- GKE: the `cloud.google.com/impending-node-termination` taint,
  `cloud.google.com/active-node-maintenance` (in progress) and
  `cloud.google.com/scheduled-maintenance-time` (pending) host maintenance
  labels, and Pods that graceful node shutdown terminated (status reason
  `Terminated`), which is how Spot and preemptible VM preemption shows up.
  GKE records node auto-upgrade and auto-repair only in Cloud Logging and
  operations, so they are seen as plain cordons and are not reported.
- AKS: Node Problem Detector Azure Scheduled Events (`PreemptScheduled`,
  `RedeployScheduled`, `TerminateScheduled`, `RebootScheduled`,
  `FreezeScheduled` and the `VMEventScheduled` condition), the node auto-drain
  taint `remediator.kubernetes.azure.com/unschedulable`, node auto-repair
  events (`NodeRebootStart`, `NodeReimageStart`, `NodeRedeployStart` and their
  `*Error` counterparts) and node pool upgrade `Drain` events.
- Any platform: Cluster Autoscaler `ScaleDown` events and its
  `ToBeDeletedByClusterAutoscaler` taint, and the Kubernetes shutdown and
  out-of-service taints.

Only Node and NodeClaim objects, their taint keys, hashed labels, conditions
and event reasons are read; event messages are not collected.

**Investigation budget.** Runbooks declare their steps; `--max-steps` and a
shared deadline bound them. `--adaptive` re-ranks hypotheses after each step,
stops early once the leader is confident, and can add a topology probe and
concurrent telemetry probes. REST and the operator accept operator-configured
probe endpoints, with per-backend tenant and auth headers that never leave
their endpoint; MCP and A2A accept only the `adaptive` flag, a narrower surface
for external agents. Their knowledge tools (`search_runbooks`,
`describe_rule`) and the optional ranking of the `incidents` tool are
likewise configured only by server flags and only read.

**Probe headers.** A multi-tenant backend (`X-Scope-OrgID` on Loki, Mimir or
Tempo) or an authenticated gateway gets headers per backend:
`--<backend>-header "Key: Value"` (repeatable) or `--<backend>-header-file`
for credentials, read from an owner-private file instead of the command line.
They exist wherever `--<backend>-endpoint` does (`scan`, `investigate`,
`doctor`, `serve`, `mcp`, `a2a-serve`, the operator and the chart). Each header
goes only to its own endpoint, probe clients refuse redirects, and only header
names are logged, at debug level.

**Remediation boundary.** A plan binds target UID, resourceVersion, evidence,
policy version and the exact patch. An Ed25519 approval binds the plan, policy
revision, validity window and a single-use nonce. The approval key can stay in
a KMS, HSM or Vault behind an external signer command, and a policy can require
several distinct approvers to co-sign (see
[signed approvals](security/approval-keys.md)). The executor transport allows
exactly one dry-run and one apply; an independent verifier confirms the result.
Execution targets a loopback API server unless the operator names the exact
remote host. Each step appends a record to a hash chain that
`lab-remediate verify-audit` checks; an optional audit sink receives every
record, HMAC-signed, before the step it records proceeds, so a copy survives
tampering on the host. `init` also writes a cluster guard (executor Role and
a ValidatingAdmissionPolicy keyed on the executor's username) that the API
server enforces, so the executor can change only its targets, only the way
their declared operations do, whatever runs on the host. See the
[threat model](security/threat-model.md) and the
[guarded remediation](remediation-operations.md).

**Admission webhook.** The guardian webhook fails open by default
(`failurePolicy: Ignore`), caches its policy for a few seconds and reports
ready only once the policy has loaded. Its serving certificate comes from Helm
or from cert-manager, and it reloads a renewed pair without a restart. It reads
each request body under a deadline before taking an evaluation slot, verifies
client certificates only with `--client-ca`, and answers `/status` only with
`--status-token-file` or a client certificate.

**Operator.** `k8g-operator` (controller-runtime) reconciles `Incident`,
`Investigation`, `GuardianPolicy` and `RemediationPlan` resources with optional
leader election. It reuses the same collector, planner and telemetry probes as
the CLI, and summarizes each probe's outcome in the `Investigation` status.
An `Investigation` or `RemediationPlan` reads about and acts on its own
namespace only; another target namespace is refused before collection.

Schemas embedded in comparison and watch outputs are kept in sync by
`scripts/sync-derived-schemas.py`; `make check` fails on drift. `make check`
also runs `make schema-compat`, which compares every schema with the latest
`v*` release tag and fails on the breaking changes listed in
[ADR 0002](adr/0002-schema-stability.md) unless the schema's version changed;
`SCHEMA_BASE=<ref>` compares with another ref. Enums whose description says
"Open enum" may gain or lose values. See
[ADR 0001](adr/0001-read-only-core.md) for the initial decisions.
