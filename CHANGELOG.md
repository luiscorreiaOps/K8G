# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
The project will adopt [Semantic Versioning](https://semver.org/) from its first
tagged release; until then no CLI or API surface is guaranteed stable.

## [Unreleased]

Nothing has been released yet. This section lists what the first release
contains.

### Diagnostics

- `scan`, `investigate` and `watch`: evidence-based findings over Kubernetes
  objects, events, logs, metrics and traces, collected read-only, each with
  severity, confidence, next steps and the evidence behind it.
- Investigations with runbooks, ranked hypotheses and the changes that
  preceded a failure (rollouts, rescales, cordons, evictions, Flux applies),
  stated as timing, not cause.
- Network reachability (`k8g reach`) from NetworkPolicy, including Cilium,
  Calico and Antrea; node disruption findings for Karpenter, Cluster
  Autoscaler, AWS, GKE and AKS.
- `k8g select` and `k8g correlate`: pick a set of resources (labels,
  owner, Node, name words, status, explicit refs), summarize and compare
  it with the rest of its workload, and relate it to one other resource
  by structure and timing, with counts and evidence, never cause.
- `k8g explain` and `--explain`: plain-language notes and read-only
  `kubectl` commands per rule, from the knowledge pack, without a model.
- `k8g doctor`: installation, access, coverage and integration checks, each
  failing one with its fix.
- Incidents history (`--db`, `k8g incidents`, `k8g db`) with postmortem
  drafts built only from stored records, and a size budget so a full disk
  does not stop `watch`.
- `k8g cases`: incident response (acknowledge, mitigate, resolve, owner,
  notes) in an append-only, hash-chained case log, with MTTD, MTTA, MTTM,
  MTTR and MTBF.
- `k8g slo` and `k8g sla`: declared SLOs (ratio and latency SLIs from
  Prometheus, or incident minutes from cases) with error budget, multiwindow
  burn alerts, forecast and coverage, and SLAs per calendar month or quarter
  in a time zone with maintenance, response limits on a 24x7 or
  business-hours clock, credit tiers and Markdown reports; `check` exits 6
  by policy, and `k8g ask slo/burn` and `sla/risk` explain them.
- `k8g slo set|remove|show`, `k8g sla set|remove|show` and `k8g slo
  report`: change the SRE file with whole-file checks, comments kept and
  each change in `sre-audit.log`; SLOs from templates for a resource;
  any period, or one resource's SLOs and incidents.
- `k8g rightsize`: requests, limits and HPA settings per workload from
  Prometheus usage, with facts, coverage and confidence; a preview, never
  applied.

### Interfaces

- `k8g console`: an interactive read-only view with overview, findings,
  incidents, topology map, coverage and investigations, driven by mouse,
  numbers, keys or commands; sortable lists that stay responsive with
  100,000 rows, background jobs, a text mode for copying, and `--plain`
  for terminals without a full screen.
- Console search over every resource (`/`, filters as you type), marking
  and `:select` with summary, compare and correlate on the selection
  engine, `:ask <your words>` routed locally to a fixed question and
  answered without a model for why-down, with pointers that open, and a
  closed list of read-only k8g commands (`:doctor`, `:cases list`, `:k8g
  select`, `:slo status`, `:rightsize`, `:ask tools`, ...) run as
  subprocesses and audited; with a model, AI tools are on as in `k8g ask`
  (`ai.tools`, `--ai-tools`) and the answer lists what K8G ran for the AI.
- Text reports laid out for people, colored on a terminal; `-o json` and
  `-o yaml` for machines.
- Notifications to webhooks, Slack, Teams, PagerDuty, Jira and ServiceNow,
  delivered from an outbox that never delays sampling; several `watch`
  processes on one `--db` queue and send each notification once.
- REST API, MCP and A2A servers, Prometheus metrics, a Grafana dashboard,
  the Guardian admission webhook and an operator with `Incident` and
  `Investigation` resources, all installable with the Helm chart. Each
  server command has its own default port, and one started on an address
  another process holds fails at once naming `--listen`.
- External analyzers (`ext.<name>.<rule>`) over a versioned gRPC contract,
  as a sidecar or a local program.

### Learning and rules

- Local rules (`--local-rules`): declarative per-cluster checks, replayed
  over saved bundles before use.
- Learned routines (`k8g learn`): hour-of-week behavior learned from
  Prometheus history and kept only when it holds on held-out data; findings
  at a routine hour are marked, never hidden. Packs can be signed and
  served to the cluster by `k8g learn serve`.

### Security

- Console SRE screen (`s`, `:sre`): SLOs and SLAs over any period, one
  resource's SLOs and incidents, and forms that add or change SLOs and
  SLAs in `--sre-file` on the workstation, each change logged; a save over
  a change made elsewhere is refused; reliability and incident strips
  (SLOs and SLAs by state, the period's mean MTTx from `--db`) open the
  screen, and the SLO table shows objective, budget left and 1h burn
  rate; each figure shows its k8g command as a terminal command in
  blue, copied with `e` or one click on it (OSC 52, or `wl-copy`/`xsel`
  run without a shell); the screen loads in modules (SLOs, SLAs,
  period, incidents), each showing its figures and progress on its
  own; its tables sort by any column, as the list screens do; a
  resource's incidents keep to its cluster when one `--db` holds several
  (`slo report --cluster`); up to 500 SLOs and 500 SLAs per file.
- Read-only by default: collection uses GET only, and the console has no
  write path to the cluster.
- Signed remediation with approval policies, multi-party approval, a
  tamper-evident audit chain that detects removed records, the requester of
  every execution, and an external audit sink required for remote clusters.
- Remediation cluster guard: `lab-remediate init` writes the executor Role
  and a ValidatingAdmissionPolicy, so the API server refuses any change by
  the executor outside its declared targets and operations, even a direct
  `PATCH` with its token.
- Advisory findings (external analyzers and local rules) never raise an
  incident above warning unless declared trusted.
- Security choices are declared as flags, in `--config` and in Helm, with an
  explicit `off`; a flag that contradicts the config file is an error.
- Credentials come from files or the environment (credential headers are
  refused on the command line); a routable listener needs TLS or an
  explicit plain-HTTP declaration; logs, reports and errors are redacted
  and escaped.

### AI

- Knowledge pack (`k8g-knowledge/3`) so any OpenAI-compatible model gets the
  domain base without training. The model stays advisory: it picks among
  fixed read-only options or writes a note marked unverified, and notes that
  suggest commands, cite unknown links or carry markup are dropped.
- Hosted and on-premises providers (OpenAI-compatible, Gemini, Azure OpenAI,
  Anthropic, Bedrock) behind an egress guard: consent, pseudonymized
  identifiers, DLP, an organization policy, dry run and an audit file.
- Hybrid runbook and incident retrieval (BM25 plus embeddings) with
  `k8g docs eval`.
- Learned incident ranking, promoted only when it beats the current model,
  with a tamper-evident event log and guards against label flooding.
- Fine-tuning kit: `k8g ai dataset export`, `k8g ai eval` as a promotion
  gate, and LoRA training served through vLLM, llama.cpp or Ollama.
- Focused AI questions (`k8g ask`, `a` in the console): fixed questions about
  one finding, incident, investigation, SRE case or the coverage, answers
  validated and marked unverified; console Preferences (`p`, `k8g
  console settings`) and settings backups without keys (`k8g config export|import`).
- Terminal AI CLIs as a provider (`--model-cli claude-code|codex`, `ai.cli`
  in `--config`, `ai.cli` in console Preferences): your own signed-in CLI
  answers the fixed questions inside a bubblewrap or Landlock sandbox, data
  on stdin, behind the same consent and egress guard as a hosted provider.
  Bubblewrap adds Landlock's network rules (TCP to port 443 only, no
  abstract unix sockets); sign-in paths are an allowlist checked where
  their links lead; a timeout ends every process the CLI started.
- AI tools for `k8g ask`: the model may run K8G's read-only tools (findings,
  investigate, explain, topology, coverage, incidents, select, correlate,
  why-down, cases with `--db`, doctor, knowledge pack) to check its answer,
  each call validated, bounded, logged and listed in the answer (`--ai-tools
  on|off`, `ai.tools`, `k8g ask tools`).
