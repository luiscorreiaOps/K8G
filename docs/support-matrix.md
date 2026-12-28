# Support matrix

What has actually been exercised, and where the evidence is. A row says
**tested** only when a test in this repository ran against the real thing;
**implemented** means the code exists and has unit or contract tests but no
run against a real instance; **not implemented** means the capability does
not exist, however reasonable it would be to expect it.

K8G is pre-release: nothing here is a compatibility promise, and the
schemas are `v1alpha1`.

## Kubernetes

| Version | Status | Evidence |
|---|---|---|
| 1.37 | Tested | the `kubernetes-matrix` leg in CI runs the core scan E2E on `kindest/node:v1.37.0`; the other E2E jobs run on the kind release's default node image |
| 1.36 | Implemented | the CI leg exists with a pinned node image but is disabled; enable it in `.github/workflows/ci.yaml` |
| 1.35 | Implemented | same, disabled |
| Amazon EKS 1.37 | Tested, by hand | chart installed with Karpenter, EKS Auto Mode storage and the AWS Load Balancer Controller (`charts/k8g/README.md`); not part of CI |
| GKE, AKS, OKE | Not implemented as native integrations | the core works through any kubeconfig; no cloud SDK is used (`go.mod` carries none), so provider-native evidence is absent |

Clusters reached through a credential plugin (EKS, GKE) need
`--allow-exec-auth`.

## Operating systems and architectures

| Target | Status | Evidence |
|---|---|---|
| Linux amd64 | Tested | CI runs the whole suite on Linux amd64, and `make image` builds and runs the container image |
| Linux arm64 | Implemented | a release target in `.goreleaser.yaml`; no CI leg runs the suite on arm64 |
| macOS amd64, macOS arm64 | Implemented | release targets in `.goreleaser.yaml`; no CI leg runs the suite on macOS |
| FreeBSD, OpenBSD, NetBSD, illumos | Builds | free space is read through `statfs` where it exists; the build is exercised, the suites are not |
| Windows | Compiles | the test suite compiles (tests needing Setsid, Mkfifo or a shell script are Unix-only); nothing is run |

## Observability backends

| Backend | Status | Evidence |
|---|---|---|
| Prometheus-compatible | Tested | `scripts/e2e.sh` and the rightsize and SLO paths query a real endpoint in the lab |
| OpenTelemetry Collector (export) | Tested | `scripts/otel-e2e.py` exports traces, metrics and logs to a live `otelcol-contrib` |
| OpenTelemetry Collector (ingestion) | Tested | `scripts/webhook-adapters-e2e.py` has a real collector exporting logs and traces to `otlp-receive-serve` with bearertokenauth; metrics are refused by design |
| Grafana Pyroscope | Tested | `scripts/pyroscope-e2e.py` reads a live self-profile from a real server |
| Loki, Tempo, Jaeger, Elasticsearch, Grafana | Implemented | typed clients with `httptest` contract tests; no run against a real instance in this repository |

## Notification and incident sources

| Source | Status | Evidence |
|---|---|---|
| Agent skill (`skills/k8g/SKILL.md`) | Tested | a test checks every command it names against the binary, refuses a mutating one, and holds it to the engine's claims |
| AG-UI event stream | Tested | `scripts/agui-e2e.py` runs the real server and a plain client against the lab |
| Alertmanager, generic signed webhook, Sentry | Tested | `scripts/webhook-adapters-e2e.py` runs each real server and persists real incidents |
| Slack, Teams, PagerDuty, Jira, ServiceNow | Implemented | outbox and delivery tests against local servers; no account of any of them is contacted |

## Security and policy integrations

| Integration | Status | Evidence |
|---|---|---|
| Guardian admission webhook, including HA and certificate rotation | Tested | `scripts/guardian-webhook-e2e.py`, `scripts/guardian-webhook-ha-e2e.py` |
| Falco and Tetragon runtime signals | Tested | `scripts/guardian-ebpf-e2e.py` installs both and correlates real events |
| Remediation cluster guard (ValidatingAdmissionPolicy) | Tested | `scripts/cluster-guard-e2e.py`, 50 checks |
| Kyverno, Gatekeeper, Trivy reports | Implemented | collected and analyzed from their CRDs, with fixtures; last live run 2026-12-09 |
| OIDC authentication | Tested | `scripts/oidc-e2e.py` against a real discovery document and JWKS |

## Service mesh and networking

| Area | Status | Evidence |
|---|---|---|
| NetworkPolicy, including Cilium, Calico and Antrea CRDs | Implemented | `k8g reach` with fixtures per flavour |
| Linkerd | Tested, 2026-12-09 | live install, edge-26.12.1; not part of CI |
| Kuma | Tested, 2026-12-09 | live install, Kuma 3.0.1; not part of CI |
| Istio | Implemented | not retested since 2026-12-09 |
| Gateway API | Tested, by hand | `scripts/gateway-api-e2e.py` installs Envoy Gateway and checks the controller's own conditions are reported; run by `scripts/local-validation.sh`, not by CI |

## GitOps

| Host | Status | Evidence |
|---|---|---|
| Flux with Gitea | Tested | `scripts/gitops-flux-gitea-e2e.py`: a real pull request, merged and reconciled |
| GitHub, GitHub Enterprise, GitLab | Implemented | `httptest` contract tests per host; no remote host has been called |
| Argo CD | Implemented | GitOps-managed detection from labels; no live run |

## Models

| Provider | Status | Evidence |
|---|---|---|
| OpenAI-compatible local servers (llama.cpp, vLLM, Ollama) | Tested | `scripts/model-integration-e2e.py` against a real `llama-server` |
| Terminal AI CLIs in a sandbox (`--model-cli`) | Implemented | sandbox and output tests; depends on the CLI the operator has signed in |
| OpenAI, Azure OpenAI, Gemini, Anthropic, Bedrock | Implemented | wire-format and egress tests against local servers; no hosted account is contacted by any test |
| Structured output, deep review | Implemented | validated against servers that honour and that ignore the schema; no hosted provider contacted |

## Not implemented

- Native cloud evidence for any provider (no cloud SDK is a dependency).
- Published binaries, images or signatures: there is no release yet, and
  `.goreleaser.yaml` has no signing stage.
