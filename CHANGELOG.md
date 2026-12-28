# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
The project will adopt [Semantic Versioning](https://semver.org/) from its
first tagged release; until then no CLI or API surface is guaranteed stable.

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
- `networkpolicy.not-enforced` only when every policy engine DaemonSet
  was read, including `calico-node` in `calico-system`, where Calico's
  operator runs it; one that could not be read makes enforcement unknown.
- Hypotheses that independently collected facts refute are marked
  contradicted and ranked at zero confidence, never as a cause: every PVC
  of the Pod Bound, containers that are Ready, containers whose images are
  running, and a workload whose every desired Pod the scheduler placed. A
  refutation always comes from an observation, never from missing evidence,
  and its explanation says which observation decided it.
- A change that landed after a failure was already observed cannot explain
  it: when the collected Events cover the window before the failure, the
  recent-change hypothesis is marked contradicted and says which failure
  signal decided it; later changes are listed either way. The first failure
  signal is an Event's first occurrence, not its latest, so a workload that
  has been crash-looping for hours no longer makes a deploy from ten
  minutes ago look like its cause.
- A Service with no ready endpoints splits into two hypotheses: a selector
  that matches no Pod, and selected Pods that are not Ready, each decided
  by the Service's own selector and the Pods' Ready condition.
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
- `k8g slo` and `k8g sla`: SLOs from Prometheus SLIs or incident minutes,
  with error budget, burn alerts and forecast; SLAs per month or quarter
  with maintenance, response limits, credits and Markdown reports.
- `k8g slo|sla set|remove|show`: edit the SRE file with whole-file checks,
  each change logged; up to 500 SLOs and 500 SLAs per file.
- `k8g rightsize`: requests, limits and HPA settings per workload from
  Prometheus usage, with facts, coverage and confidence; a preview, never
  applied.
- `rightsize` lists only workloads, Pods and HPAs, and sizes each range
  read by the series it returns: 28 workloads over 14 days went from 2600
  requests and 96 s to 416 requests and 41 s, with identical reports.
- `plan bump-cpu-limit`: the operation a `pod.cpu-throttled` finding
  suggests, x1.5 up to 8 cores, only for a container that has a CPU limit.

### Measurement

- The restart-count baseline (`behavior.restart-count-anomalous`) is
  calibrated against a labeled corpus (`tests/calibration`): per-window
  recall 1.00 at 29.8 false positives per 1000 scored observations, down
  from 171.6. The reported z-score is now a z-score (the tracked mean
  absolute deviation is converted to a standard deviation), a CUSUM
  crossing must hold three observations before it is called a trend shift,
  a reported shift becomes the new reference so a cycling series is not
  re-reported on every pass, and the smoothing factor is the cell the
  corpus measures lowest. A parameter change has to update the pinned
  numbers in the same commit, so its cost is visible.

### Interfaces

- `k8g console`: an interactive read-only view with overview, findings,
  incidents, topology map, coverage and investigations, driven by mouse,
  numbers, keys or commands; sortable lists that stay responsive with
  100,000 rows, background jobs, a text mode for copying, and `--plain`
  for terminals without a full screen.
- Console search (`/`), selection with summary, compare and correlate,
  `:ask` in your own words, and a closed list of read-only k8g commands,
  each run audited.
- Console SRE screen (`s`): SLOs, SLAs and incidents over any period,
  loaded in modules, sortable, with forms that edit the SRE file on the
  workstation; every shown command can be copied with `e` or a click.
- With `--db`, console incidents show how often and since when each was
  recorded, read without writing the file; a finding's evidence names
  the object it observed and when.
- Leaving the console stops the k8g command it started, also when the
  console is killed: no run keeps reading the cluster after it.
- Text reports laid out for people, colored on a terminal; `-o json` and
  `-o yaml` for machines.
- `k8g otlp-receive-serve`: an authenticated OTLP/HTTP receiver, so an
  OpenTelemetry Collector exporting a record at WARN or above, or a span
  whose status is ERROR, makes K8G collect and persist an incident now. The
  record's text and the span's name, status message and attributes never
  become a finding and are never stored. Metrics are refused: a threshold
  belongs to rules you can review and replay, not to an endpoint that would
  define one silently. Also the chart's `otlp-receive` mode, with
  `k8g otlp-receive-health` as its probe.
- `--otel-logs` exports K8G's own log events to the OTLP endpoint as written
  locally, without terminal colors, so export cannot disclose more than the
  local log.
- `k8g query pyroscope`: a continuous profile over a window, as the
  functions holding the most self time; `pod.oom-killed` findings carry the
  matching query.
- Notifications to webhooks, Slack, Teams, PagerDuty, Jira and ServiceNow,
  delivered from an outbox that never delays sampling; several `watch`
  processes on one `--db` queue and send each notification once.
- `integrations test` resolves the PagerDuty alert it opens, and
  `--notify-pagerduty-events-url` reaches EU accounts or a local receiver;
  given without a routing key file it is an error, never ignored. The
  resolve is sent even after a failed or interrupted trigger.
- Commands that only read `--db` (incidents, cases list/show/metrics/
  verify, slo, sla, ask, the console) open it read-only: they never
  migrate it, change its mode or write it.
- An agent skill (`skills/k8g/SKILL.md`) that drives K8G read-only; a test
  checks every command it names against the binary.
- `k8g agui-serve`: the read-only pipeline as an AG-UI event stream, with a
  closed request set (`scan`, `incidents`, `coverage`, `changes`), no model
  and no write path. Each request is one word and takes no argument.
- REST API, MCP and A2A servers, Prometheus metrics, a Grafana dashboard,
  the Guardian admission webhook and an operator with `Incident` and
  `Investigation` resources, all installable with the Helm chart.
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

- Read-only by default: collection uses GET only, and the console has no
  write path to the cluster.
- Signed remediation with approval policies, multi-party approval, a
  tamper-evident audit chain that detects removed records, the requester of
  every execution, and an external audit sink required for remote clusters.
- `identityScopes` in a remediation policy narrows what each gateway
  identity may execute; it can only narrow, and an identity with no entry
  cannot execute.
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
- The operator's remediation runs as the chart deploys it: the state on a
  volume with the Pod's fsGroup is accepted only for the group the chart
  declares (`--remediation-state-group-id`), and plans are drafted from
  what the verifier credentials read through the policy's own endpoint.
- Long-running receivers bound what unauthenticated or slow clients can
  hold: TokenReview calls, A2A tasks, AG-UI streams, alert dedup memory,
  MCP sessions and the store's journal and outbox reads.
- A client certificate is checked against its own issuer's CRL; an OIDC
  issuer that is down is asked once per interval, not once per request.
- Every server that can listen beyond loopback serves TLS
  (`--tls-cert-file`, mutual TLS with `--tls-client-ca-file`), webhooks,
  AG-UI, OTLP receiver and execution gateway included; the chart offers
  `otlpReceive.tls`. Tests fail on any new server without it.
- A Git token travels only over https (or to loopback): the clone and
  every pull request provider check the URL where the token leaves.
- `operator.namespace` limits the operator's reads to a Role in that
  namespace instead of a cluster-wide ClusterRole.
- Servers review bearer tokens (TokenReview, OIDC) within a shared
  budget, so made-up tokens cannot spend the reviewer without bound.
- The generic webhook refuses plain http off loopback, like every other
  destination; `watch` and `guardian` refuse it at startup.
- Audit records name the OS user, or `uid-<n>` in a container, never
  "unknown". A replayed lab approval no longer hides the run it
  repeats, and `auto-run` refuses a revoked policy before reading.
- `helm-check` fails on a Pod that mounts a Secret its non-root UID
  cannot read; NOTES warns when admission enforcement fails open.
- The outbox drain reads each destination a page at a time, so a long
  queue no longer costs a drain every pending id in memory.
- `auto-run` and the operator bump the memory limit of a workload that
  is down only because its container is OOM-killed, including one replica
  in a restart loop; the signed plan pins the Pod selector the check
  reads. Only the workload's own Pods count, a recent OOM, and no replica
  may be missing for another reason.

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
- Focused AI questions (`k8g ask`, `a` in the console): fixed questions
  about one finding, incident, investigation, SRE case or the coverage,
  answers validated and marked unverified; console Preferences (`p`) and
  settings backups without keys.
- Terminal AI CLIs as a provider (`--model-cli claude-code|codex`): your
  own signed-in CLI answers inside a bubblewrap or Landlock sandbox,
  behind the same consent and egress guard as a hosted provider.
- AI tools: the model may run K8G's read-only tools to check its answer,
  each call validated, bounded, logged and listed in the answer
  (`--ai-tools on|off`).
- `--model-structured-output`: OpenAI-compatible and Azure providers answer
  as JSON that K8G validates against the task's schema itself; other
  providers refuse the setting.
- `--model-deep-review`: one extra request in which the model corrects what
  the tool results do not support; an unusable review keeps the answer.
  Both are console settings too (`ai.structured-output`,
  `ai.deep-review`), and neither combines with a terminal AI CLI.
