# KubeGuardrail (K8G)

[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)

**Intelligent Kubernetes Operations & Runtime Protection**

K8G is a Kubernetes-native, LLM-agnostic intelligence engine designed for cloud engineers, SREs, and platform engineering teams. It collects evidence, diagnoses workload failures, correlates incidents, and detects risky changes without requiring an LLM.

Optional AI models assist investigations, while deterministic rules and explicit policies keep operational decisions verifiable and controlled.

> Detect. Understand. Protect. Resolve.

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

### Monitor and replay

```bash
k8g watch -n demo --samples 3 --interval 5s --timeout 30s
k8g scan -n demo --export evidence.json -o json
k8g replay --file evidence.json -o json
```

## Capabilities

| Area | Current functionality |
| --- | --- |
| Diagnostics | CrashLoopBackOff, OOMKilled, image pull, scheduling, workload availability, PVC and endpoint failures, Node pressure, ResourceQuota, Ingress, cert-manager Certificate expiry, CronJob staleness, lingering Job/Pod failures, Kyverno PolicyReport violations |
| Investigation | Typed runbooks, bounded probes, candidate hypotheses (including a live-metrics probe-failure signal) and topology |
| Incident intelligence | Grouping, timelines, snapshot comparison and offline replay |
| Monitoring | Bounded polling (optionally Watch-triggered for faster reaction), EWMA/MAD, CUSUM and per-Pod anomaly detection |
| Runtime Guardian | Declarative, versioned admission policy (enforce/shadow/disabled) and audit-log signals; enforcement limited to lab policies |
| Remediation | Review-only scale plans, signed execution against a disposable lab fixture, and GitOps pull-request drafts (Gitea) for GitOps-managed targets Argo CD/Flux reconcile |
| Integrations | Authenticated REST (optionally backed by a real Kubernetes identity via TokenReview/SubjectAccessReview, not just a shared token), MCP stdio, A2A JSON-RPC and optional notifications |
| Observability | Read-only query clients for Prometheus, Loki, Grafana and Tempo; a live Prometheus-based CPU/memory/PVC saturation probe; an Alertmanager webhook receiver; Prometheus metrics export, OpenTelemetry traces and metrics, webhooks, Slack and Teams |
| Deployment | Standalone CLI and Helm Job, CronJob, API, metrics, A2A and Alertmanager-webhook modes |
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

K8G is under active development, with ongoing improvements in operational intelligence, runtime protection, automated remediation, multi-cloud integration, and protocol interoperability.

Features are introduced incrementally, with an emphasis on reliability, security, portability, and operational safety.

Diagnostic commands and agent-facing interfaces operate in read-only mode. Remediation and admission enforcement are currently limited to controlled test environments.

## Documentation

- [Architecture](docs/architecture.md)
- [Helm deployment](charts/k8g/README.md)
- [REST API contract](docs/openapi.json)

## Development

```bash
make check race
make helm-check
```

For local cluster setup, run `make lab-up lab-apply` with kind installed. Run `make e2e` for integration tests against the dedicated `kind-k8g-lab` cluster; its kubeconfig is stored in `.cache/lab/kubeconfig`.

## License

[Apache 2.0](LICENSE) · maintained by [K8G](https://github.com/luiscorreiaOps).
See [NOTICE](NOTICE) for attribution.

---

**K8G — Think with evidence. Act with limits.**
