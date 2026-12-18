# K8G

[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
[![CI](https://github.com/luiscorreiaOps/K8G/actions/workflows/ci.yaml/badge.svg)](https://github.com/luiscorreiaOps/K8G/actions/workflows/ci.yaml)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](go.mod)

**Intelligent Kubernetes Operations & Runtime Protection**

K8G is a Kubernetes-native, LLM-agnostic intelligence engine designed for cloud engineers, SREs, and platform engineering teams. It collects evidence, diagnoses workload failures, correlates incidents, and detects risky changes without requiring an LLM.

Optional AI models assist investigations, while deterministic rules and explicit policies keep operational decisions verifiable and controlled.

> Detect. Understand. Protect. Resolve.

**Contents:** [Why K8G?](#why-k8g) · [Quickstart](#quickstart) · [Capabilities](#capabilities) · [Architecture](#architecture) · [Deployment](#deployment) · [Project Status](#project-status) · [Documentation](#documentation) · [Development](#development)

---

## Why K8G?

- **No LLM required:** deterministic diagnostics work without model inference or external AI services.
- **Flexible AI integration:** compatible text-only models can assist investigations through constrained A/B decisions; the current advisor connects only to a loopback model endpoint.
- **Evidence-driven:** findings include resource relationships, supporting evidence and collection gaps.
- **Runtime protection:** detect risky changes and explore policy-controlled remediation without granting execution authority to models.
- **Kubernetes-native:** standalone Go CLI, Helm deployment and namespace-scoped access.
- **Interoperable:** REST, MCP, A2A, Prometheus, OpenTelemetry and webhook integrations.

## Quickstart

Requires Go 1.26.11 or later and access to a Kubernetes cluster.

Build from the repository and add the binary to your PATH:

```bash
go build -o bin/k8g ./cmd/k8g
export PATH="$PWD/bin:$PATH"

k8g version
k8g scan --context lab -n demo --llm off
```

Replace `lab` and `demo` with your cluster context and namespace.

Use a trusted kubeconfig. Exec authentication requires explicit opt-in with `--allow-exec-auth`. In-cluster authentication requires `--in-cluster`.

### Investigate a problem

```bash
k8g diagnose deployment/checkout -n demo
k8g investigate deployment/checkout -n demo --max-steps 2
k8g incidents -n demo
k8g topology -n demo -o json
```

### Optional LLM integration

With a compatible model server running on the same host or in the same Pod and reachable through a loopback HTTP endpoint:

```bash
k8g investigate deployment/checkout -n demo \
  --llm choice \
  --model-endpoint http://127.0.0.1:8088 \
  --model local
```

The current experimental advisor accepts text-only A/B responses and falls back to deterministic investigation if the model is unavailable or returns an invalid answer.

### Optional AI explanation of statistical anomalies

`k8g watch`'s EWMA/MAD/CUSUM restart-count anomaly detector (see [Monitoring](#capabilities)) is also available from a single `investigate` run via `--baseline-file`, and can optionally ask the same local model for a short, sanitized free-text note on an already-detected anomaly:

```bash
k8g investigate deployment/checkout -n demo \
  --baseline-file anomaly-baseline.json \
  --llm choice --model-endpoint http://127.0.0.1:8088 --model local \
  --anomaly-ai-explain
```

The statistical detector stays the only thing that decides whether something is anomalous; the model never sees raw metrics or decides severity, correlation or cause, and its output is sanitized (control/escape characters stripped, recognizable secret shapes redacted) and always rendered labeled as an unverified AI note, never merged into a Finding's deterministic explanation. `--baseline-file` is reused as-is across repeated `investigate` and `watch` invocations against the same cluster — a single `investigate` run is exactly one more sample toward the same learned baseline.

### Adaptive investigation

`--adaptive` ranks hypotheses by confidence after each step, stops early once the leading one is confident enough, and explores a wider probe set (including topology) — all from evidence already collected, no extra cluster calls:

```bash
k8g investigate deployment/checkout -n demo --adaptive --max-steps 2
```

It can also run real concurrent probes against Loki, Prometheus and Tempo, and reuse prior-incident knowledge from a local SQLite store:

```bash
k8g investigate deployment/checkout -n demo --adaptive \
  --loki-endpoint http://loki.logging.svc:3100 \
  --prometheus-endpoint http://prometheus.monitoring.svc:9090 \
  --tempo-endpoint http://tempo.tracing.svc:3200 \
  --db incidents.db
```

See [Architecture](docs/architecture.md) for how hypothesis ranking, topology probing and the runbook variant selection actually work.

### Index local runbooks

```bash
k8g docs index --path ./runbooks --db incidents.db
k8g docs search --path ./runbooks --db incidents.db --query "pod restart"
k8g investigate deployment/checkout -n demo --llm choice \
  --db incidents.db --runbooks-path ./runbooks
```

The index stores Markdown in the explicitly selected local SQLite database. Files are treated as untrusted reference data and are never executed. Indexing is bounded to 500 files, 256 KiB per file and 10 MiB total; symlinked Markdown files are rejected.

### Monitor and replay

```bash
k8g watch -n demo --samples 3 --interval 5s --timeout 30s
k8g scan -n demo --export evidence.json -o json
k8g replay --file evidence.json -o json
```

## Capabilities

| Area | Current functionality |
| --- | --- |
| Diagnostics | CrashLoopBackOff, OOMKilled, image pull, scheduling (optionally backed by a real per-Node predicate simulation), workload availability, PVC and endpoint failures, Node pressure, ResourceQuota, Ingress, cert-manager Certificate expiry, CronJob staleness, lingering Job/Pod failures; optional PolicyReport (Kyverno-compatible), Gatekeeper, Gateway API, Kuma mTLS, Trivy vulnerability and VPA findings, plus FluxCD Kustomization/HelmRelease reconciliation status; read-only RBAC effective-permission checks (`rbac can-i`) |
| Investigation | Typed runbooks with conditional variants; deterministic or adaptive mode (confidence-ranked hypotheses, early stop, topology probing, hypothesis graph, blast radius); real concurrent log/metric/trace probes; prior-incident reuse and cross-service correlation; indexed local runbooks are also retrievable by the Kubernetes resource they reference, not just by keyword, and can be kept current automatically via a signed webhook-triggered reindex |
| Incident intelligence | Grouping, timelines, snapshot comparison and offline replay; optional AES-256-GCM encrypted-at-rest storage for replay bundles (Evidence Vault: key rotation and integrity verification included) |
| Monitoring | Bounded polling (optionally Watch-triggered for faster reaction), EWMA/MAD, CUSUM and a multivariate (restart rate, OOM kills, not-ready and waiting containers) anomaly detector, also available from a single `investigate --baseline-file` run; optional sanitized AI explanation of a detected anomaly (`--anomaly-ai-explain`) |
| Runtime Guardian | Declarative, versioned admission policy (enforce/shadow/disabled); observation-only detection from Kubernetes audit, Falco and Tetragon logs, continuously tailed (checkpointed, resumable, deduplicated) with optional cross-source correlation by resource identity; the chart's default policy protects the disposable lab, while custom policies can express other scopes; admission enforcement is opt-in and has only been validated in the local kind lab |
| Remediation | Review-only scale plans, signed execution against a disposable lab fixture, a separate break-glass approval path for audited emergency overrides, and bounded low-risk auto-remediation (cooldown/budget-limited, gated on dependent-service and SLO health) for targets that explicitly opt in; every attempt is recorded in a hash-chained, independently re-verifiable audit log, with a durable per-identity kill switch; an authenticated HTTP execution gateway lets external agents request the same signed or auto-approved execution without local shell or kubeconfig access; GitOps pull-request drafts (Gitea, GitHub or GitLab) for GitOps-managed targets Argo CD/Flux reconcile |
| Integrations | Authenticated REST, MCP stdio and A2A JSON-RPC — all three support adaptive investigation; REST alone exposes the operator-configured external probes and incident store, and optionally a real Kubernetes identity via TokenReview/SubjectAccessReview instead of a shared token |
| Observability | Read-only query clients for Prometheus, Loki, Grafana and Tempo; a live Prometheus-based CPU/memory/PVC saturation probe; signed webhook receivers for Alertmanager, Sentry and a generic external caller, each persisting a re-collected Incident; Prometheus metrics export, OpenTelemetry traces and metrics, outbound webhooks (with a durable, retryable notification outbox), Slack and Teams |
| Deployment | Standalone CLI; Helm Job, CronJob, API, metrics and A2A modes; webhook receivers run as CLI server commands; a `doctor` command health-checks the installation and every configured optional dependency |
| Cloud context | Provider detection from Kubernetes metadata |

## Architecture

```mermaid
flowchart TD
    A[Kubernetes evidence] --> B[Deterministic engine]
    B --> C[Investigation and incidents]
    D[Optional local LLM] -. Advisory .-> C
    C --> E[Reports and alerts]
    C --> F[Policy and approval]
    F --> G[Restricted lab executor]
    G --> H[Independent verification]
```

The investigation engine is evolving. Model output is advisory and cannot authorize mutations.

## Deployment

K8G can run directly from your workstation or inside Kubernetes using its [Helm chart](charts/k8g/README.md).

The project is currently built and tested from source. Published release binaries and container images are not yet available.

## Project Status

K8G is under active development. Diagnostic commands and agent-facing interfaces (REST, MCP, A2A) operate read-only. Remediation and admission enforcement are currently limited to controlled test environments — a disposable lab cluster, never a production target — pending broader field validation.

## Documentation

- [Architecture](docs/architecture.md)
- [Helm deployment](charts/k8g/README.md)
- [REST API contract](docs/openapi.json)

## Development

```bash
make check race
make helm-check
```

For local cluster setup, run `make lab-up lab-apply`.
Run `make e2e` for integration tests against the dedicated `kind-k8g-lab`; its kubeconfig is stored in `.cache/lab/kubeconfig`.

## License

[Apache 2.0](LICENSE) · maintained by [K8G](https://github.com/luiscorreiaOps/K8G).

---

**K8G — Think with evidence. Act with limits.**
