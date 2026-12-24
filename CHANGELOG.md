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
  external signer, a tamper-evident audit chain with a head anchor (records
  removed from the end are detected), the requester of every execution,
  suspension, resume and revocation, and an external audit sink, required
  for non-loopback clusters unless declared off.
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
  plus local rules, learned packs and external analyzers, each failing check
  with the fix to apply. One version request tells an unreachable API server
  apart before any list is tried, independent checks run at once, and a
  terminal shows an animated progress line (`--no-progress` turns it off).
  The report groups checks by area, working ones first, then what needs
  attention with its fix and what was not configured, and ends with a tally.
- Helm chart with NetworkPolicy, PodDisruptionBudgets, per-component resources
  and render-time guards for unsafe combinations.
- `k8g console` (`ui`): an interactive read-only view of one snapshot with
  overview, findings, incidents, a topology map and coverage screens,
  finding details and investigations. Every action works by mouse, number,
  arrow keys or a typed command (`:investigate`, `:map`, `:explain`, `:ns`,
  `:find`); `--plain` (automatic without a terminal or with `TERM=dumb`)
  prints numbered pages read line by line; `--file` opens an exported
  bundle. On a cluster it opens on every namespace unless `-n` or
  `--config` declares a scope. It has no write path, sanitizes cluster
  text before drawing, never queries the terminal, and restores it on
  exit, signal or crash.
  [docs/console-screens.md](docs/console-screens.md) maps every screen; a
  test walks the console and fails when the map is out of date.
- Lists have a predictable order: incidents by severity, then size;
  coverage by state, then resource, written as kubectl does
  (`deployments.apps`); status tables (rules check, models test, outbox,
  reach, learn limits) list working rows first. `--ranking` keeps its
  learned order.
- The text report of scan, investigate, diagnose, replay, incidents,
  topology and watch has doctor's layout: a header, titled sections, each
  resource once with its findings as a tree (worst first, a workload next
  to its Pods), text wrapped to the terminal, complete coverage in one line
  and a closing tally; `--explain` notes come before the tally. Resource
  kinds and rule names have their own colors, also in the console. Use
  `-o json` or `-o yaml` for a stable machine-readable format.
- Help for every command is rewritten for people, with examples, flags
  laid out in columns and flags shared by a parent named once.
- `db` errors say how a database is created, and a missing directory is
  named.
- The console overview shows the kubeconfig context, the cluster name when
  it differs and the Kubernetes version beside the cluster ID.
- `k8g version` prints one labelled line per fact (`K8G Version:`,
  `Commit:`).
- Tables fit the terminal: a long last column wraps under itself (pipes
  and files keep whole rows). `compare`, `incidents list`, `models list`
  and `explain RULE` use the report layout: `compare` groups incidents by
  what happened to them and names rules that are new or gone.
- Table output and logs are colored on a terminal (severity, coverage and
  hypothesis states), after alignment and only for anchored tokens, with
  16-color ANSI and ASCII fallbacks; `--color auto|always|never`,
  `NO_COLOR` and `TERM=dumb` are honored, and JSON, YAML, MCP and
  completion output are never colored.
- `-n` takes a comma-separated list of up to 50 namespaces, each listed and
  authorized separately; targets can be named `namespace/kind/name`.
  Coverage names the namespaces whose list was incomplete, the client rate
  limit grows with the list, and any incomplete coverage (deadline,
  denial, failure) is warned about with a fix.
- `k8g db size|trim|export|import|reset` and `watch --db-max-bytes`: the
  history database trims its oldest history to stay under a size budget
  and retries a write once after trimming, so a full disk does not stop
  watching; export and import go through `VACUUM INTO` with an integrity
  check; `reset` offers a backup first, asks before deleting and refuses a
  file whose table names are not plain identifiers.
- Investigations: `oom-killed` and `application-exit` hypotheses confirmed
  from container status; `node-not-ready` when a resource's Pods run on a
  not-Ready Node (finding `pod.on-unready-node`); `node-pod-capacity` for
  `Too many pods`; scheduling hypotheses (node and pod affinity,
  anti-affinity, topology spread) for Pending Pods and workloads, whose
  findings now read their Pods' Events; the most specific rule leads the
  investigation; a continuing BackOff keeps an older cause Event usable;
  one `pod.unschedulable` finding per Pod with the scheduler's reason.
- Grafana dashboard (`charts/k8g/dashboards/k8g-overview.json`, uid
  `sre-k8g`) rebuilt for Grafana 12 and 13: status, findings and rules,
  incidents, collection health and a per-instance table, with a description
  on every panel and no empty boxes. `scripts/validate-grafana-dashboard.py`
  checks that each panel returns data on a live Grafana
  ([docs/grafana.md](docs/grafana.md)).
- Metrics: `k8g_findings`, `k8g_incidents` and `k8g_coverage_entries` (gauges
  no longer use the `_total` suffix) always report every severity and status,
  0 included; new `k8g_findings_by_rule`, `k8g_scan_objects`,
  `k8g_scan_timestamp_seconds`, `k8g_scan_duration_seconds` and
  `k8g_build_info`.
- Local rules (`--local-rules`, `k8g rules check`): declarative per-cluster
  checks that add advisory `local.<name>` findings (at most warning, with an
  expiry), replayed over saved bundles before use: each must fire on the
  problem and never on a healthy snapshot. Rules run no code, never change
  built-in findings and never reach models, runbooks or remediation
  ([docs/local-rules.md](docs/local-rules.md)).
- Learning (`k8g learn`, `--learned-pack`): hourly workday and weekend
  routines learned from Prometheus-compatible history and kept only when
  they hold on held-out windows (walk-forward), plus rules that passed the
  replay gate, stored in a learned pack outside `--db`. Findings that come
  at a routine hour are marked `learned.context: routine-hour`, never hidden
  or lowered. A model can name routines from statistics only, as unverified
  notes. Every change is a new generation with who made it; `pause`,
  `resume`, `delete`, `edit`, `rollback`, `--learned off` and
  `K8G_LEARNED=off` undo or compare. Writes are atomic and a full disk is
  logged with what to do ([docs/learning.md](docs/learning.md), ADR 0003).
- `k8g learn serve`: a gRPC plugin that serves learned packs to every K8G
  instance of a cluster as an external analyzer, reloading new generations.
  The analyzer protocol gains the optional `Routines` call and the
  `routines` and `learned-pack` capabilities, additive within `v1alpha1`.
- Learned packs can be signed (Ed25519, `k8g learn keygen`, `--sign-key`)
  and readers can require trusted keys (`--learned-trust`). Flags, the
  `--config` file's `learned` section and the Helm values each declare
  signing on or off for themselves; a flag that contradicts the config file
  stops the command.
- Helm: `learned.enabled` serves learned packs from a read-only claim to the
  scan Job through a `k8g learn serve` sidecar; `learned.build.schedule`
  adds a CronJob that rebuilds the pack from Prometheus.
- Learned packs report how full each limit is and warn near one; notes
  keep people's words before a model's.
- `CreateContainerConfigError` investigations use a `pod-config` runbook and a
  `missing-config` hypothesis confirmed by the Pod's status, instead of the
  scheduling runbook.
- Fewer false findings on new clusters and nodes: `pod.unschedulable` only
  for Pods not scheduled now (FailedScheduling events outlive the problem),
  a registry name that does not resolve is reported by `pod.image-pull`
  instead of `pod.dns-resolution-failure`, and `change.preceded-failure`
  leaves out a new workload's own creation and a Node's recovery (Ready
  again, pressure gone), which no longer lowers confidence as a disruption.
  Routine autoscaler rescales are not suspects either.
- Hardening: each external analyzer sidecar has its own socket volume and
  UID, which `--external-analyzer-uid` checks against the socket's owner and,
  on Linux, the serving process; only the `learned` analyzer adds routine
  context; exec analyzers run the very file that was checked and leave no
  child process behind. The Guardian webhook reads request bodies before
  taking a slot, can require client certificates (`--client-ca`), serves
  `/status` only with `--status-token-file` or a client certificate, caps
  policy files at 1 MiB and needs `allowEmpty: true` for a policy with no
  rules; watch checkpoints live in a private state directory.
  `RemediationPlan` and `Investigation` act only in their own namespace.
  Learned pack writers wait for each other, and local rules files must be
  owned by you or root. Redaction covers more secret forms, logs and `query`
  output escape control characters, JSON nested deeper than 64 levels is
  refused and the incident database is private (0600).
- Hardening: `watch --db` delivers the outbox in the background within one
  sampling interval, destinations at the same time and each in order, with
  backoff for a failing one, so a hanging destination no longer delays
  samples, and delivery errors no longer store or log the destination URL.
  Credential headers are refused in `--header` flags (use the header file;
  `query` gained `--header-file`); `query grafana` gained `--token-file` and
  `--token-env`, warns on an inline `--token`, never sends a token over plain
  http to a remote host and no longer echoes backend error bodies (the other
  query backends' errors are shortened the same way). A routable
  `--listen` needs TLS or an explicit `--allow-plaintext-listen` (also
  `serve.plaintextListen` in `--config` and `allowPlaintextListen` in Helm).
  JSON output escapes C1 and bidirectional characters, `-o yaml` no longer
  fails on them, and a kubeconfig `proxy-url` is named in the log and in
  `doctor`.
- Exit codes: a missing or invalid `--file` evidence bundle exits 2 and an
  unreadable one 1; `watch` stopped by SIGINT or SIGTERM exits 0.

### AI

- Knowledge pack (`k8g-knowledge/3`): versioned notes for every finding rule
  and the prompt templates, including routine naming and the reorganization
  of learned series, so any OpenAI-compatible model gets the domain base
  without training. Past the learned series limit a connected model may
  order only the near-tied series at the cut. The model stays advisory: it picks among fixed
  read-only options or writes a note marked as unverified.
- Hybrid retrieval: runbook chunks and similar past incidents searched with
  BM25 and embeddings, fused with Reciprocal Rank Fusion; `k8g docs eval`
  reports recall@k, MRR and nDCG.
- Learned incident ranking from anomaly signals, recurrence, blast radius and
  remediation history, trained continuously by `watch --ranking` and
  promoted only when it beats the current model on a time-ordered holdout.
  Its state is tamper-evident: an append-only, hash-chained event log in
  the database records every label, version, promotion and rollback; a
  state that does not verify falls back to severity order with a warning;
  label bursts and new actor names are weighted down and held for review;
  an optional event key authenticates the log (`ranking seal`).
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
