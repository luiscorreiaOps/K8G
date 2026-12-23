# K8G

[![CI](https://github.com/luiscorreiaOps/K8G/actions/workflows/ci.yaml/badge.svg)](https://github.com/luiscorreiaOps/K8G/actions/workflows/ci.yaml)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)

**K8G finds out why a Kubernetes workload is broken and shows the evidence.**

It reads the cluster (read-only), runs deterministic checks, groups related
problems into incidents and walks a runbook to rank the likely causes. Every
conclusion points to the objects and events behind it. A language model is
optional and never decides or acts.

It runs as a CLI, as a Job or service in the cluster, or as a tool for AI
agents through MCP and A2A, on any conformant Kubernetes cluster.

```text
$ k8g scan -n demo
K8G | scope=demo | coverage=complete | model=off | remediation=not_executed
SEVERITY  RESOURCE                         ANALYZER               OBSERVATION
warning   Service/demo/broken              service.no-endpoints   Service has no ready endpoints in the collected EndpointSlices.
warning   PersistentVolumeClaim/demo/data  storage.pvc-pending    PVC is Pending; binding/provisioning cause is unresolved.
warning   Pod/demo/crash                   pod.oom-killed         Container app has an OOMKilled termination; memory limit: 64Mi.
warning   Pod/demo/crash                   pod.crash-loop         Container app is in CrashLoopBackOff (3 restarts). Cause is unresolved.
```

## Why K8G

- **Evidence over guesses.** Findings cite their evidence, and the report says
  what could not be read, so a missing permission never looks healthy.
- **Safe on real clusters.** GET-only collection, namespace-scoped by default;
  Secrets, log text and environment variables are never stored.
- **Small core, everything else opt-in.** `scan` and `investigate` need only
  the Kubernetes API. Operator, admission webhook, remediation, API servers and
  AI are separate modes, off by default.
- **Controlled actions.** Fixes are reviewable plans that run only with a
  signed approval, independent verification and a hash-chained audit log.

## Quickstart

```bash
git clone https://github.com/luiscorreiaOps/K8G && cd K8G
make build && export PATH="$PWD/bin:$PATH"

k8g replay --file testdata/replay.json     # try it without a cluster
k8g scan -n <namespace> --explain          # findings plus what they mean
k8g investigate deployment/<name> -n <namespace> --adaptive \
  --prometheus-endpoint http://prometheus.monitoring.svc:9090 \
  --loki-endpoint http://loki.observability.svc:3100
```

Clusters that authenticate through a credential plugin (EKS, GKE) need
`--allow-exec-auth`.

## What it detects

| Area | Examples |
|---|---|
| Workloads | Crash loops, OOM kills, image pulls, failing probes, unavailable or never-created replicas |
| Scheduling and capacity | Unschedulable Pods, node pools at their limit, Node drains and Spot interruptions, quotas, HPA and PDB limits, saturation |
| Networking | Services without endpoints, broken Ingress and Gateway API routes, NetworkPolicies blocking traffic or not enforced, DNS loops |
| Storage | Pending PVCs, missing StorageClasses, attach and mount failures |
| Security and policy | Kyverno, Gatekeeper and Trivy reports, risky Pod templates, RBAC, audit-log activity with Falco and Tetragon |
| Changes and trends | What changed before a failure (rollouts, image changes, rescales, cordons, GitOps applies), anomalies across samples |
| Your own rules | [External analyzers](docs/external-analyzers.md) in any language, over gRPC or as a local program |

## How it works

```mermaid
flowchart LR
    A[Kubernetes API<br/>read-only] --> B[Minimized evidence<br/>+ coverage]
    B --> C[Deterministic analyzers]
    C --> D[Incidents]
    D --> E[Runbook investigation]
    T[Logs / metrics / traces] -.-> E
    M[Optional model] -. advisory .-> E
    E --> R[Report / API / alerts]
    E --> P[Reviewable plan]
    P --> S[Signed approval] --> X[Guarded execution<br/>+ verification]
```

Details in [architecture](docs/architecture.md).

## AI layer

Optional and evaluation-gated: a knowledge pack for any OpenAI-compatible
model, hybrid search over your runbooks and past incidents, a learned incident
ranking, and a fine-tuning kit. Hosted providers get pseudonymized, DLP-scanned
prompts under an egress policy.

## Ways to run it

| Mode | Use it for |
|---|---|
| CLI | Scans and investigations from a workstation |
| Helm Job or CronJob | Periodic in-cluster reports ([chart](charts/k8g/README.md)) |
| `serve`, `mcp`, `a2a-serve` | REST API, AI assistants and other agents; token-authenticated and read-only |
| `metrics-serve` | Prometheus metrics for alerting |
| Webhook receivers | Investigations started by Alertmanager, Sentry or a signed caller |
| Operator | `Incident` and `Investigation` custom resources |
| Guardian webhook | Admission rules such as "never delete this namespace" |

Run `k8g --help` for every command and `k8g <command> --help` for its flags.

## Documentation

- **Design:** [architecture](docs/architecture.md), [threat model](docs/security/threat-model.md), [decision records](docs/adr)
- **Features:** [network reachability](docs/network-reachability.md), [external analyzers](docs/external-analyzers.md), [remediation operations](docs/remediation-operations.md), [approval keys](docs/security/approval-keys.md)
- **AI layer:** [model foundation](docs/ai/model-foundation.md), [retrieval](docs/ai/rag.md), [ranking](docs/ai/ranking.md), [providers](docs/ai/providers.md)
- **Interfaces:** [local API](docs/openapi.json), [Helm chart](charts/k8g/README.md)
- **Index:** [llms.txt](llms.txt), every doc as a plain-text link

## Data handling

K8G keeps resource names, status fields and references, never Secret values,
log text, Event messages or full manifests. Nothing leaves the machine unless
you configure an endpoint (telemetry, notifications, audit sink, model). See
[SECURITY.md](SECURITY.md).

## Project status

Pre-release: no published binaries or images yet, and schemas are `v1alpha1`.
See the [changelog](CHANGELOG.md).

## Contributing

```bash
make check race security helm-check   # tests, lint, gosec, chart checks
make lab-up lab-apply e2e             # end-to-end tests on kind
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[Apache 2.0](LICENSE)
