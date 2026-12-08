# KubeGuardrail (K8G)

[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)

**Intelligent Kubernetes Operations & Runtime Protection**

K8G is a local-first Kubernetes intelligence engine designed for Cloud Engineer, SRE and Platform teams. It collects evidence, diagnoses workload failures, correlates incidents and detects risky changes without requiring an LLM.

Optional local AI assists investigations, while deterministic rules and explicit policies keep operational decisions verifiable and controlled.

> Detect. Understand. Protect. Resolve.

## Why K8G?

- **No LLM required:** deterministic diagnostics work without model inference or external AI services.
- **Local-first AI:** even small text-only models can assist investigations through constrained A/B decisions.
- **Evidence-driven:** findings include resource relationships, supporting evidence and collection gaps.
- **Runtime protection:** detect risky changes and explore policy-controlled remediation without granting execution authority to models.
- **Kubernetes-native:** standalone Go CLI, Helm deployment and namespace-scoped access.
- **Interoperable:** REST, MCP, A2A, Prometheus, OpenTelemetry and webhook integrations.

## Quickstart

Requires Go 1.26 or later and access to a Kubernetes cluster.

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

### Use a local LLM

With a compatible local model server running:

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
| Diagnostics | CrashLoopBackOff, OOMKilled, image pull, scheduling, workload availability, PVC and endpoint failures |
| Investigation | Typed runbooks, bounded probes, candidate hypotheses and topology |
| Incident intelligence | Grouping, timelines, snapshot comparison and offline replay |
| Monitoring | Bounded polling, EWMA/MAD, CUSUM and per-Pod anomaly detection |
| Runtime Guardian | Risky resource changes and audit-log signals; enforcement limited to lab policies |
| Remediation | Review-only scale plans and signed execution against a disposable lab fixture |
| Integrations | Authenticated REST, MCP stdio, A2A JSON-RPC and optional notifications |
| Observability | Prometheus metrics, OpenTelemetry traces and metrics, webhooks, Slack and Teams |
| Deployment | Standalone CLI and Helm Job, CronJob, API, metrics and A2A modes |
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

The investigation engine is evolving Model output is advisory and cannot authorize mutations.

## Deployment

K8G can run directly from your workstation or inside Kubernetes using its [Helm chart](charts/k8g/README.md).

The project is currently built and tested from source. Published release binaries and container images are not yet available.

## Project status

K8G is under development. Its diagnostic CLI and bounded monitoring have been validated locally against kind.

- Validated platform: Linux amd64, Go 1.26 and Kubernetes 1.37.0.
- Native AWS, Azure, GCP and OCI API integrations and a continuously reconciling operator are planned.
- Service mesh and cloud compatibility beyond kind has been reviewed but not live-validated.
- General-purpose production remediation, persistent incident memory and advanced adaptive reasoning remain in development.
- Slack and Teams delivery has been tested against local HTTP endpoints, and A2A against its wire protocol; live third-party interoperability remains to be validated.

Diagnostic commands and agent-facing interfaces are read-only. The current executor and admission enforcement are restricted to disposable laboratory scenarios.

## Documentation

- [Architecture](docs/architecture.md)
- [Helm deployment](charts/k8g/README.md)
- [REST API contract](docs/openapi.json)
- [Apache License 2.0](LICENSE)

## Development

```bash
make check race
make helm-check
```

See the roadmap for local cluster setup, resilience tests, model evaluation and integration validation.

## License

[Apache 2.0](LICENSE) · maintained by [Luis Correia](https://github.com/luiscorreiaOps).
See [NOTICE](NOTICE) for attribution.

---

**K8G — Think with evidence. Act with limits.**
