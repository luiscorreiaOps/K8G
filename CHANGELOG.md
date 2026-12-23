# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
The project will adopt [Semantic Versioning](https://semver.org/) from its first
tagged release; until then no CLI or API surface is guaranteed stable.

## [Unreleased]

Nothing has been released yet. This section lists what the first release
contains.

### Diagnostics and response

- `scan`, `investigate` and `watch`: evidence-based findings over Kubernetes
  objects, events, logs, metrics and traces, collected through a GET-only
  transport, with severity, confidence, next steps and the evidence behind
  each finding.
- Network reachability (`k8g reach`) from NetworkPolicy evidence, including
  Service ports and opt-in Cilium, Calico and Antrea policy engines, and a
  finding when the network plugin does not enforce NetworkPolicy.
- Node disruption and interruption findings for Karpenter, Cluster
  Autoscaler, AWS, GKE and AKS.
- Signed remediation with approval policies, multi-party approval, an
  external signer, a tamper-evident audit chain and an external audit sink.
- Guardian admission webhook and audit-event reader, operator with
  `Incident` and `Investigation` resources, REST API, MCP and A2A servers,
  Prometheus exporter and Grafana dashboard.
- `investigate` lists the changes that preceded a workload's first failure
  signal (new ReplicaSet revisions with per-container image changes,
  rescales, Node cordons and evictions, Flux applies), reconstructed from
  collected evidence with its window and gaps stated; rule
  `change.preceded-failure` reports timing, not cause.
- `k8g explain` and `--explain`: plain-language notes per finding rule (what
  it means, likely causes, how to tell them apart) and read-only `kubectl`
  commands, from the knowledge pack and without a model.
- External analyzers: custom checks in any language as a gRPC sidecar or a
  local program (`--external-analyzer`, `--external-analyzer-exec`, chart
  `externalAnalyzers`) over a versioned protobuf contract. They receive
  already-collected evidence and no credentials; their findings are
  validated, reported as `ext.<name>.<rule>` and never used by runbooks,
  remediation or models.
- Notifications to webhooks, Slack, Teams, PagerDuty, Jira and ServiceNow,
  cut to each destination's size limit, honouring `Retry-After`, with
  deduplication counted in the logs.
- Per-backend tenant and auth headers for the Loki, Prometheus, Tempo,
  Elasticsearch and Jaeger probes (`--<backend>-header`,
  `--<backend>-header-file`, chart `headersSecret`), for example
  `X-Scope-OrgID` on multi-tenant backends; values are never logged or
  reported.
- `k8g incidents report --id`: a postmortem draft in Markdown or JSON
  (summary, timeline, impact, root-cause hypotheses with their state,
  detection, resolution, action items, evidence gaps) built only from stored
  records, with no model; a section without a record says so.
- `k8g incidents list --since/--until` selects incidents active in a time
  window, as RFC 3339 times or durations such as `36h` or `7d`.
- Operator notes recorded with an actionable label (`incidents feedback
  --note`) come back, marked unverified, on the prior and similar past
  incidents of later investigations and in the `search_runbooks` tool.
- `k8g doctor`: installation, cluster access, coverage and integration checks,
  each failing check with the fix to apply.
- Helm chart with NetworkPolicy, PodDisruptionBudgets, per-component resources
  and render-time guards for unsafe combinations.

### AI

- Knowledge pack (`k8g-knowledge/1`): versioned notes for every finding rule
  and the prompt templates, so any OpenAI-compatible model gets the domain
  base without training. The model stays advisory: it picks among fixed
  read-only options or writes a note marked as unverified.
- Hybrid retrieval: runbook chunks and similar past incidents searched with
  BM25 and embeddings, fused with Reciprocal Rank Fusion; `k8g docs eval`
  reports recall@k, MRR and nDCG.
- Learned incident ranking from anomaly signals, recurrence, blast radius and
  remediation history, trained continuously by `watch --ranking` and
  promoted only when it beats the current model on a time-ordered holdout.
- Fine-tuning: `k8g ai dataset export` (redacted, rule-held-out validation
  split), `k8g ai eval` as a promotion gate against the base model, and a
  LoRA/QLoRA kit in `training/` with serving through vLLM, llama.cpp or
  Ollama.
- Hosted and on-premises model providers (OpenAI-compatible, Gemini, Azure
  OpenAI, Anthropic, Bedrock) behind an egress guard: explicit consent,
  pseudonymized identifiers, outbound DLP (including Grafana service account
  tokens), an organization egress policy, dry run and an audit file.
- Explain notes are dropped when they cite a URL absent from the prompt or
  suggest a mutating `kubectl`, `oc` or `helm` command.
- Advisor metrics over OTLP: `k8g.advisor.calls` by task, profile and outcome,
  and `k8g.advisor.tokens` by direction.
- Similar past incidents in the advisor prompt carry the operator's
  unverified note (no actor), inside the untrusted-data block and through the
  egress guard.
- Agent tools: MCP and A2A `search_runbooks` and `describe_rule`, and
  optional ranking in the `incidents` tool.
