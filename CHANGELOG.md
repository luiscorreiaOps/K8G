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
- Notifications to webhooks, Slack, Teams, PagerDuty, Jira and ServiceNow.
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
  pseudonymized identifiers, outbound DLP, an organization egress policy,
  dry run and an audit file.
- Agent tools: MCP and A2A `search_runbooks` and `describe_rule`, and
  optional ranking in the `incidents` tool.
