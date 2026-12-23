# K8G

[![CI](https://github.com/luiscorreiaOps/K8G/actions/workflows/ci.yaml/badge.svg)](https://github.com/luiscorreiaOps/K8G/actions/workflows/ci.yaml)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)

**K8G finds out why a Kubernetes workload is broken and shows the evidence.**

When a deployment stops working, engineers usually piece the story together
from `kubectl describe`, events, logs, metrics and traces. K8G does that
automatically and read-only. It collects a minimized snapshot of the cluster,
runs deterministic checks, groups related problems into incidents and walks
through a runbook to rank the likely causes. Every conclusion points to the
evidence behind it. A language model is optional and never makes decisions.

It is built for SREs, platform engineers and on-call developers. It runs as a
CLI, as a Job or service inside the cluster, or as a tool for AI agents through
MCP and A2A. It works with any conformant Kubernetes cluster, managed or
self-hosted.

```text
$ k8g scan -n demo          # explanations shortened
K8G | scope=demo | coverage=complete | model=off | remediation=not_executed
SEVERITY  RESOURCE                         ANALYZER               OBSERVATION
warning   Service/demo/broken              service.no-endpoints   Service has no ready endpoints in the collected EndpointSlices.
warning   PersistentVolumeClaim/demo/data  storage.pvc-pending    PVC is Pending; binding/provisioning cause is unresolved.
warning   Pod/demo/pending                 pod.pending            Pod scheduling failed (Unschedulable); inspect scheduler and volume evidence.
warning   Deployment/demo/checkout         workload.unavailable   Deployment has 0/2 available replicas; this may be a rollout in progress.
warning   Pod/demo/pull                    pod.image-pull         Container app cannot pull its image; registry cause is unresolved.
warning   Pod/demo/crash                   pod.oom-killed         Container app has an OOMKilled termination; memory limit: 64Mi.
warning   Pod/demo/crash                   pod.crash-loop         Container app is in CrashLoopBackOff (3 restarts). Cause is unresolved.
```

## Why K8G

- **Evidence over guesses.** Each finding lists the objects and events that
  support it, and the report states which resources could not be read. A
  missing permission never looks like a healthy cluster.
- **Safe to point at real clusters.** Diagnostics use a GET-only transport and
  namespace-scoped permissions by default, and sensitive data (Secrets, log
  text, environment variables) is never stored.
- **Works without AI, better with it.** Detection is deterministic. An optional
  local model gets a built-in knowledge pack and hybrid retrieval over your
  runbooks and past incidents, and an opt-in ranking model learns from feedback
  which incidents need attention. None of them can change severity or act.
- **A small core, everything else opt-in.** The core is the read-only `scan`
  and `investigate`, which need nothing but access to the Kubernetes API. The
  operator, admission webhook, remediation, API servers and AI layer are
  separate modes, all off by default, so an install runs only what it enables.
- **Fits existing tooling.** It reads Prometheus, Mimir, Loki, Tempo, Jaeger,
  Falco, Tetragon, Kyverno, Gatekeeper, cert-manager, Trivy and Flux data
  when available; none is required, and a missing one shows up in the report
  as a limitation, never as a failed run. It notifies Slack, Microsoft Teams,
  PagerDuty, Jira, ServiceNow or any signed webhook.
- **Controlled actions.** Fixes are proposed as reviewable plans. Execution
  requires a cryptographically signed approval, separate credentials and
  independent verification, and every step lands in a hash-chained audit log
  that can be copied off the host as it is written.

## Quickstart

**1. Build** (Go 1.26+):

```bash
git clone https://github.com/luiscorreiaOps/K8G && cd K8G
make build && export PATH="$PWD/bin:$PATH"
```

**2. Try it without a cluster** by replaying the bundled evidence snapshot:

```bash
k8g replay --file testdata/replay.json
```

**3. Scan a namespace** in your current kubeconfig context:

```bash
k8g scan -n <namespace>
```

Managed clusters that authenticate through a credential plugin (EKS
`aws eks get-token`, GKE `gke-gcloud-auth-plugin`) need `--allow-exec-auth`.

**4. Investigate a failing workload:**

```bash
k8g investigate deployment/checkout -n demo --adaptive \
  --loki-endpoint http://loki.observability.svc:3100 \
  --prometheus-endpoint http://prometheus.monitoring.svc:9090
```

The output shows the runbook steps taken, ranked hypotheses with their
evidence, related logs, metrics and traces, and the blast radius.

A multi-tenant backend (`X-Scope-OrgID` on Loki, Mimir or Tempo) or an
authenticated gateway gets its headers per backend: `--loki-header`,
`--prometheus-header`, `--tempo-header`, `--elasticsearch-header` and
`--jaeger-header` take repeatable `"Key: Value"` entries, and
`--<backend>-header-file` reads credentials such as `Authorization` from an
owner-private file instead of the command line. They exist wherever the
matching `--<backend>-endpoint` does: `scan`, `investigate`, `doctor`, `serve`,
`mcp`, `a2a-serve` and the operator. Each header goes only to its own endpoint,
probe clients refuse redirects, and only header names are logged, at debug
level.

```bash
printf 'Authorization: Bearer %s\n' "$TOKEN" > mimir.headers && chmod 600 mimir.headers
k8g investigate deployment/checkout -n demo --adaptive \
  --prometheus-endpoint http://mimir-gateway.observability.svc/prometheus \
  --prometheus-header 'X-Scope-OrgID: team-a' --prometheus-header-file mimir.headers
```

## What it detects

| Area | Examples |
|---|---|
| Pods and workloads | Crash loops, OOM kills, image pull and container config errors, failing probes, unavailable workloads, replicas that are never created, outdated StatefulSet revisions |
| Scheduling | Unschedulable Pods, confirmed by an optional per-Node predicate simulation (affinity, taints, topology spread) |
| Networking and DNS | Services without endpoints, Ingress backends pointing at missing Services, Gateway API routes not accepted, NetworkPolicies blocking DNS, NetworkPolicies the network plugin does not enforce, CoreDNS forward loops |
| Storage | Pending PVCs (aware of `WaitForFirstConsumer`), missing StorageClasses, provisioning, attach and mount failures, PVC capacity saturation |
| Nodes and capacity | Pods on Nodes being drained or removed (Karpenter, Cluster Autoscaler, Spot and preemptible interruptions, GKE host maintenance, AKS scheduled events, auto-drain, auto-repair and upgrades), Node pressure and readiness, ResourceQuota limits, HPAs at their ceiling or unable to scale, PDBs blocking disruptions, VPA status, CPU/memory saturation and rightsizing from live metrics |
| Batch | Failed Jobs, stale CronJobs |
| Security and policy | Kyverno PolicyReports and ClusterPolicyReports, Gatekeeper violations, Trivy vulnerabilities, risky Pod templates, dangling RBAC references, effective permissions (`rbac can-i`) |
| Certificates and mesh | cert-manager expiry, Kuma mTLS certificate rotation |
| GitOps | Flux Kustomization and HelmRelease reconciliation status |
| Runtime activity | RBAC changes, `exec`/`attach`/`port-forward`, Secret reads and token issuance from audit logs (including EKS, GKE and AKS exports), correlated with Falco and Tetragon alerts |
| Recent changes | New ReplicaSet revisions (with per-container image changes), rescales, Node cordons and condition changes, evictions and GitOps applies that preceded a workload's first failure signal, listed by `investigate` as timing, not cause |
| Trends | Restart-rate and multivariate anomalies over repeated samples (`watch`) |
| Your own rules | Checks for proprietary CRDs or internal conventions as [external analyzers](docs/external-analyzers.md) in any language (gRPC sidecar or local program), reported as `ext.<name>.<rule>` |

## How it works

```mermaid
flowchart LR
    A[Kubernetes API<br/>read-only] --> B[Minimized evidence<br/>+ coverage]
    B --> C[Deterministic analyzers]
    C --> D[Incidents]
    D --> E[Runbook investigation]
    T[Logs / metrics / traces] -.-> E
    M[Optional local model] -. advisory .-> E
    E --> R[Report / API / alerts]
    E --> P[Reviewable plan]
    P --> S[Signed approval] --> X[Guarded execution<br/>+ verification]
```

1. **Collect.** Paginated, budgeted list calls; only allowlisted status fields
   are kept, and each resource records whether its collection was complete.
2. **Analyze.** Rules turn evidence into findings, and a graph of owners,
   selectors, nodes and volumes links related objects into incidents.
3. **Investigate.** A typed runbook queries more evidence step by step and
   ranks hypotheses by confidence. Telemetry probes adapt to the label and
   metric conventions the backend uses.
4. **Act (optional).** A plan binds the exact change to the observed state. It
   runs only with a signed, single-use approval, and an independent identity
   verifies the result.

Details: [architecture](docs/architecture.md) and
[threat model](docs/security/threat-model.md).

## AI layer

Every part is opt-in and runs against local or allowlisted endpoints. Tuned
models and retrained ranking models are used only after they pass an
evaluation gate. The model can be local, on-premises or hosted
([providers](docs/ai/providers.md)).

| Part | What it does | Evaluation |
|---|---|---|
| [Knowledge pack](docs/ai/model-foundation.md) | Versioned domain notes for every finding rule, added to the prompts of any OpenAI-compatible model | Coverage test over all rule IDs |
| [Hybrid retrieval](docs/ai/rag.md) | BM25 and embedding search over runbook chunks and similar past incidents, fused with Reciprocal Rank Fusion | `k8g docs eval` (recall@k, MRR, nDCG) |
| [Learned ranking](docs/ai/ranking.md) | Logistic model over anomaly signals, recurrence, blast radius and remediation history, trained continuously from feedback | Champion/challenger on a time-ordered holdout (AUC, NDCG) |
| [Fine-tuning](docs/ai/model-foundation.md#training) | Dataset export and a LoRA/QLoRA recipe for open-weight models | `k8g ai eval` gate against the base model |
| [Hosted providers](docs/ai/providers.md) | OpenAI-compatible (OpenAI, Gemini, OpenRouter, Groq, Mistral, LiteLLM), Azure OpenAI, Anthropic and Bedrock, with explicit consent, pseudonymized names, outbound DLP, an org egress policy, dry run and audit | `k8g models test`, `k8g ai eval` against a local baseline |

## Ways to run it

| Mode | Use it for |
|---|---|
| CLI | Ad-hoc scans and investigations from a workstation |
| Helm `scan` Job or CronJob | Periodic in-cluster reports ([chart](charts/k8g/README.md)) |
| REST API (`k8g serve`, chart mode `api`) | Dashboards and internal tools ([OpenAPI](docs/openapi.json)) |
| MCP server (`k8g mcp`) | AI assistants through the [Model Context Protocol](https://modelcontextprotocol.io), over stdio or authenticated HTTP; read-only tools `scan`, `incidents`, `investigate`, `plan`, `query_incident_graph`, `search_runbooks` and `describe_rule` |
| A2A server (`k8g a2a-serve`, chart mode `a2a`) | Other agents through the [Agent2Agent protocol](https://a2a-protocol.org) (JSON-RPC) |
| Prometheus exporter (`k8g metrics-serve`, chart mode `metrics`) | Finding and coverage metrics for alerting |
| Webhook receivers | Starting investigations from Alertmanager, Sentry or a signed generic caller |
| Operator | `Incident` and `Investigation` custom resources that also query logs, metrics and traces, with leader election |
| Guardian webhook | Admission rules such as "never delete this namespace", with certificates from Helm or cert-manager |

Every API mode requires a token (static, Kubernetes ServiceAccount or OIDC) and
none of them changes the cluster. The admission webhook is called by the API
server over TLS. Changes go only through the remediation engine
(`lab-remediate`, its execution gateway or the operator's `RemediationPlan`),
always behind a signed approval. Policies can require several approvers, and the
signing key can stay in Vault, a cloud KMS or an HSM
([approval keys](docs/security/approval-keys.md)).

### Operational logs

Long-running modes log to stderr and warn when a limit or timeout cuts work
short. `--log-level debug` adds request detail and `--log-format json` suits log
pipelines; the chart sets both through `log.level` and `log.format`.

## Commands

| Command | Purpose |
|---|---|
| `scan`, `diagnose` | Report findings for a namespace or one resource |
| `explain`, `--explain` | Plain-language note per finding rule: what it means, likely causes, how to tell them apart and read-only `kubectl` commands to start with |
| `investigate`, `investigations` | Run a runbook investigation; list past ones |
| `incidents`, `topology` | Grouped incidents; the resource graph |
| `incidents list`, `incidents report` | Persisted incidents, filtered by time window (`--since`, `--until`); a postmortem draft in Markdown or JSON from stored records only, with no model |
| `watch` | Repeated sampling with change triggers and anomaly detection |
| `scan --export`, `replay`, `compare` | Save, replay offline and diff evidence snapshots |
| `query`, `logs` | Read-only Prometheus, Loki, Tempo and Grafana queries; container logs |
| `rbac can-i` | Effective permissions from collected RBAC |
| `reach` | Whether NetworkPolicies (and, opt-in, Cilium, Calico or Antrea policies) allow traffic between two workloads or to a Service port, including flows restricted by L7 rules |
| `guardian` | Analyze audit, Falco and Tetragon logs |
| `plan`, `lab-remediate` | Draft a change; approve, dry-run, execute, verify, revoke |
| `store` | Create, rotate and verify Evidence Vault keys; prune old bundles |
| `docs` | Index, search and evaluate local Markdown runbooks (lexical or hybrid) |
| `ranking`, `incidents feedback` | Inspect, train, promote or roll back the ranking model; label incidents |
| `ai dataset export`, `ai eval` | Build a fine-tuning dataset; compare a tuned model with its base |
| `doctor`, `cloud-context` | Check K8G's own state (versions, coverage, NetworkPolicy enforcement, notification queue, integrations); detect the cloud provider |

Run `k8g <command> --help` for flags.

## Data handling

K8G stores resource names, status fields and references. It never stores Secret
values, log text, Event messages, environment variables or full manifests.
Nothing is sent to an external service unless you configure an endpoint for
telemetry queries, notifications, a remediation audit sink, a model or an
embedding server. Model and embedding endpoints must be on loopback unless
explicitly allowlisted. A hosted model provider additionally needs
`--model-allow-external`, receives pseudonyms instead of namespace and resource
names, and gets only DLP-scanned prompts within the limits of an optional
organization egress policy ([data protection](docs/ai/providers.md#data-protection)).
See [SECURITY.md](SECURITY.md).

## Project status

K8G is pre-release and under active development. There are no published
binaries or images yet, so build from source. Schemas are `v1alpha1` and may
change. Changes are in the [changelog](CHANGELOG.md).

## Contributing

```bash
make check race    # format, vet, lint, unit and race tests
make security      # static security analysis (gosec)
make helm-check    # chart lint and rendering checks
make lab-up lab-apply e2e   # end-to-end tests on a local kind cluster
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## References

- G. V. Cormack, C. L. A. Clarke and S. Büttcher. [Reciprocal Rank Fusion
  outperforms Condorcet and individual rank learning
  methods](https://doi.org/10.1145/1571941.1572114). SIGIR 2009.
- S. Robertson and H. Zaragoza. [The Probabilistic Relevance Framework: BM25
  and Beyond](https://doi.org/10.1561/1500000019). Foundations and Trends in
  Information Retrieval, 2009.
- E. J. Hu et al. [LoRA: Low-Rank Adaptation of Large Language
  Models](https://arxiv.org/abs/2106.09685). 2021.
- T. Dettmers et al. [QLoRA: Efficient Finetuning of Quantized
  LLMs](https://arxiv.org/abs/2305.14314). 2023.
- [Model Context Protocol specification](https://modelcontextprotocol.io/specification)
  and [Agent2Agent protocol specification](https://a2a-protocol.org/latest/specification/).

## License

[Apache 2.0](LICENSE)
