# K8G <img src="docs/images/k8g-mark.svg" alt="" width="44" align="right">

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

![Colored k8g output: findings by severity, resource and rule](docs/images/cli-replay.svg)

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
k8g console --file testdata/replay.json    # interactive view: mouse, numbers, keys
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

![How K8G works: read-only collection, deterministic analyzers, runbook investigation with an optional advisory model, reviewable plans and signed, guarded execution](docs/images/how-it-works.svg)

Details in [architecture](docs/architecture.md).

## AI layer

Optional and evaluation-gated: a knowledge pack for any OpenAI-compatible
model, hybrid search over your runbooks and past incidents, a learned incident
ranking, and a fine-tuning kit. Hosted providers get pseudonymized, DLP-scanned
prompts under an egress policy.

## Ways to run it

| Mode | Use it for |
|---|---|
| CLI and `console` | Scans, investigations and an interactive [console](docs/console.md) from a workstation |
| Helm Job or CronJob | Periodic in-cluster reports ([chart](charts/k8g/README.md)) |
| `serve`, `mcp`, `a2a-serve`, `agui-serve` | REST API, AI assistants, other agents and agent UIs; token-authenticated and read-only |
| `metrics-serve` | Prometheus metrics for alerting and a [Grafana dashboard](docs/grafana.md) |
| Webhook and OTLP receivers | Investigations started by Alertmanager, Sentry, a signed caller or an OpenTelemetry Collector |
| Operator | `Incident` and `Investigation` custom resources |
| Guardian webhook | Admission rules such as "never delete this namespace" |

![k8g console: overview with coverage, findings by severity and incidents](docs/images/console-overview.svg)

Run `k8g --help` for every command and `k8g <command> --help` for its flags.

## Documentation

- **Design:** [architecture](docs/architecture.md), [threat model](docs/security/threat-model.md), [support matrix](docs/support-matrix.md), [decision records](docs/adr)
- **Features:** [network reachability](docs/network-reachability.md), [external analyzers](docs/external-analyzers.md), [SRE cases, response times, SLOs and SLAs](docs/sre.md), [remediation operations](docs/remediation-operations.md), [approval keys](docs/security/approval-keys.md)
- **AI layer:** [model foundation](docs/ai/model-foundation.md), [retrieval](docs/ai/rag.md), [ranking](docs/ai/ranking.md), [providers](docs/ai/providers.md)
- **Interfaces:** [console](docs/console.md), [AG-UI stream](docs/agui.md), [Dashboards](docs/grafana.md), [local rules](docs/local-rules.md), [learning](docs/learning.md), [local API](docs/openapi.json), [Helm chart](charts/k8g/README.md)
- **Index:** [llms.txt](llms.txt)

## Data handling

K8G keeps resource names, status fields and references, never Secret values,
log text, Event messages or full manifests. Nothing leaves the machine unless
you configure an endpoint (telemetry, notifications, audit sink, model). See
[SECURITY.md](SECURITY.md).

## Project status

Pre-release: no published binaries or images yet, and schemas are `v1alpha1`.
See the [changelog](CHANGELOG.md) and the
[support matrix](docs/support-matrix.md), which separates what has been run
against the real thing from what only has unit tests.

## Contributing

```bash
make check race security helm-check   # tests, lint, gosec, chart checks
make lab-up lab-apply e2e             # end-to-end tests on kind
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[Apache 2.0](LICENSE)
