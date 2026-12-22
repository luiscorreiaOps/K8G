# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
The project will adopt [Semantic Versioning](https://semver.org/) from its first
tagged release; until then no CLI or API surface is guaranteed stable.

## [Unreleased]

### Added

- `reach` evaluates Calico (`--include-calico-policies`: NetworkPolicy,
  GlobalNetworkPolicy and Tier) and Antrea (`--include-antrea-policies`:
  NetworkPolicy, ClusterNetworkPolicy and Tier) policies together with
  Kubernetes NetworkPolicies, following the enforcing plugin's tiers, order and
  rule actions; fields it cannot evaluate give `indeterminate` with the reason.
  Flows allowed only by Cilium L7 rules or Antrea `l7Protocols` are reported as
  `l7-restricted` with a summary of the constraints. Chart values
  `calicoPolicies.enabled` and `antreaPolicies.enabled` grant get/list on
  exactly those resources.
- `node.interruption` and `pod.node-disrupting` recognise AKS scheduled events
  (`PreemptScheduled`, `RedeployScheduled`, `TerminateScheduled`,
  `RebootScheduled`, `FreezeScheduled`, condition `VMEventScheduled`), node
  auto-drain, auto-repair and node pool upgrade drains; GKE host maintenance
  labels and Pods stopped by graceful node shutdown (Spot and preemptible
  preemption); and Cluster Autoscaler `ScaleDown` events on any platform.
  Findings carry platform-specific next steps.
- Remediation operations `bump-memory-request` (memory request x1.5, at most
  4Gi and never above the limit) and `raise-hpa-max` (HPA `maxReplicas` +25%,
  at most 50 and within policy bounds), each with its own verifier, rollback
  and policy gate. `k8g plan suggest` maps findings to the operation that
  addresses them.
- External signer for approval keys (`--signer-config`, operator
  `--remediation-signer-config`, chart `operator.remediation.signerConfigFile`):
  the key can stay in Vault Transit, AWS KMS, Google Cloud KMS or a PKCS#11 HSM;
  example wrappers are in `examples/signers/`.
- Multi-party approval: policies can trust several approver keys and require N
  distinct signatures (`lab-remediate cosign`, `lab-remediate keygen`).
  Break-glass counts as one signature unless the policy opts out, quorum
  policies cannot be used for automatic remediation, and audit records list
  every approver in `approverKeyIDs`.
- ServiceNow incident destination for `watch`, `integrations` and `doctor`
  (`--notify-servicenow-url`, `--notify-servicenow-credentials-file`): one
  incident per K8G incident, deduplicated by `correlation_id`, work notes on
  change, and resolution when the incident clears
  (`--notify-servicenow-close-code`).
- `make schema-compat` (part of `make check`) compares `schemas/` with the
  latest `v*` tag and fails on the breaking changes listed in ADR 0002 unless
  the schema version changed. `make contracts` also checks that goldens cover
  every top-level `bundle` and `report` property and that open enums are
  described as such.
- Chart: `nodeSelector`, `tolerations` and `affinity` apply to every Pod the
  chart creates, so K8G can run on tainted or dedicated node pools.
- Operational logging for every long-running mode: a configuration banner, one
  line per event with level and component, shutdown and uptime markers, and
  rate-limited warnings when a rate, concurrency, session or table limit
  refuses work, when a timeout cuts work short, and on 401/403 and 5xx
  answers. `--log-level`/`--debug` (HTTP requests, per-resource collection
  steps, outbound calls) and `--log-format json`; chart values `log.level` and
  `log.format`.
- A2A `--push-allow-host` and chart value `a2a.pushAllowHosts`.
- Guardian webhook `/readyz`, used by the chart's readiness probe, and
  `--policy-refresh-interval` (default 5s).
- `watch` comments on an incident's Jira issue when a complete sample no
  longer contains it, and with `--notify-jira-resolve-transition` (for example
  `Done`) also moves the issue through that transition.
- Operator `Investigation`s also query Loki, Prometheus/Mimir and Tempo when
  `--loki-endpoint`, `--prometheus-endpoint` or `--tempo-endpoint` (chart
  `operator.probes`) are set; each probe's outcome is summarized in
  `status.summary.externalProbes`.
- External audit sink for remediation: `--audit-sink-url` with
  `--audit-sink-secret-file` (`lab-remediate`, exec gateway),
  `--remediation-audit-sink-url` (operator, chart `operator.auditSink`). Each
  hash-chain record is POSTed with an HMAC signature, its exact bytes, SHA-256
  and previous hash, so a receiver with immutable storage can re-verify the
  chain; a record that cannot be shipped stops the execution.
- `guardianWebhook.certManager`: cert-manager issues and renews the admission
  webhook's serving certificate (chart-created CA or an existing issuer) and
  its cainjector keeps the `caBundle` current; the webhook reloads renewed
  pairs without a restart.
- `watch --store-keep N` keeps only the newest N bundles of a run, deleting
  older ones and making room within `--store-max-bytes` instead of stopping.
- `--include-cluster-policy-reports` and chart value `clusterPolicyReports`
  collect cluster-scoped ClusterPolicyReports for `policy.violation` findings.
- `pod.node-disrupting` reports Pods on Nodes being removed (Karpenter, Cluster
  Autoscaler, AWS Node Termination Handler, GKE termination taints), and
  `node.interruption` turns Spot interruption, rebalance and instance lifecycle
  events into findings on the Node or NodeClaim.
- Runbooks `dns-resolution`, `node-disruption` and `autoscaling-capacity`.
- Chart values `api.probes` set Loki, Prometheus and Tempo endpoints for the
  REST API's adaptive investigations.
- Operator `--remediation-remote-endpoint` (chart
  `operator.remediation.remoteEndpoint`) for RemediationPlan execution against
  a named non-loopback API server.
- Release workflow for tags: binaries for Linux, macOS and Windows, a
  multi-arch image on GHCR, and the Helm chart as an OCI artifact, each signed
  with cosign and published with an SBOM and build provenance.
- CI runs the end-to-end suite on Kubernetes 1.35, 1.36 and 1.37
  (`make lab-up KIND_NODE_IMAGE=...`).
- Grafana dashboard for the metrics endpoint, shipped as a ConfigMap with
  `metrics.grafanaDashboard.enabled`.
- `k8g reach FROM TO --port N` evaluates whether NetworkPolicies allow
  traffic between two workloads from collected evidence, names the policies
  that decide it, reports anything it cannot evaluate as indeterminate, and
  warns when the cluster's network plugin does not enforce NetworkPolicy.
  The destination can be a Service: its port is translated to each Pod's
  target port, and named ports resolve against the Pod's declared ports.
  With `--include-cilium-policies`, CiliumNetworkPolicies and
  CiliumClusterwideNetworkPolicies are evaluated too, including deny rules
  and `enableDefaultDeny`.
- `networkpolicy.not-enforced` finding (warning), one per namespace, when
  NetworkPolicies or Cilium policies exist but the network plugin does not
  enforce them (for example the EKS VPC CNI with its network policy agent
  off). Detection reads only the network plugin DaemonSets in kube-system;
  the chart grants that with `networkPolicyInsight.enabled`.
- NetworkPolicy enforcement detection recognizes kindnet, which enforces
  NetworkPolicy from the version shipped with kind v0.24 (image tag
  v20240813) onward.
- Jira issues for incidents from `watch` (Jira Cloud and Server/Data Center,
  REST API v2). Each issue is labeled with the incident ID and Jira is
  searched before creating, so an open incident never opens a second issue.
- `k8g doctor` reports the K8G and Kubernetes versions, names the resources
  behind incomplete coverage and why, reports whether NetworkPolicy is
  enforced, counts pending and dead-lettered outbox notifications, and checks
  Jira and PagerDuty configuration without sending anything. A new `warn`
  status flags these without failing the command. Every failing or warning
  check carries a `fix` with the change to make, including ready-to-run
  `kubectl create role` commands for denied resources, and the output ends
  with a "Needs attention" summary. A cluster connection failure is reported
  as a `cluster-connection` check instead of aborting.
- A one-time welcome message on the first run, on stderr, pointing to
  `k8g doctor` and the project repository. The CLI records it in the user's
  configuration directory; chart Deployments record it in a Pod volume
  (`K8G_STATE_DIR`). `K8G_NO_WELCOME=1` disables it.
- PagerDuty notifications (Events API v2) from `watch` and `integrations test`,
  deduplicated by incident ID and delivered through the durable outbox. An
  alert is resolved when its incident is absent from a later complete sample.
  The routing key is read from a private file.
- `guardian --audit-log -` reads standard input, and audit exports from GKE
  (Cloud Logging) and AKS (diagnostic logs) are accepted alongside EKS
  (CloudWatch) exports.
- `lab-remediate --allow-remote-endpoint` runs signed remediation against a named
  non-loopback API server (for example a dev EKS cluster). All other guards stay
  in place.
- Chart value `prometheusProbe` adds live saturation and rightsizing findings to
  the scan Job.
- Guardian reads audit events exported from CloudWatch Logs
  (`aws logs filter-log-events` output) as well as newline-delimited JSON.
- Audit signals carry their resource and timestamp, so `--correlation-window`
  links API actions (for example `pods/exec`) with Falco and Tetragon signals
  on the same Pod.
- Telemetry probes detect the backend's conventions: Loki stream labels
  (Kubernetes or OpenTelemetry style), Prometheus metrics from cAdvisor,
  kube-state-metrics or OpenTelemetry, Mimir path prefixes, and Tempo/Jaeger
  OpenTelemetry resource attributes. Workload targets map to Pod-name patterns
  per controller kind.
- Prometheus queries retry once on transport errors.

### Security

- External signers run an argv without a shell, with a timeout and an output
  cap, and every returned signature is verified against the policy's trusted
  key before use.
- ServiceNow requires https (loopback excepted), refuses redirects and redacts
  credentials from upstream error text.
- A2A push notification URLs must be https to a public address unless their
  host is allowed with `--push-allow-host`; the address is checked again at
  connect time (DNS rebinding) and redirects are refused.
- Webhook, Slack and Teams notifications no longer follow redirects; Slack and
  Teams URLs, which carry their own secret, must use https.
- OIDC issuers and their `jwks_uri` must use https (plain http only for
  loopback), and JWKS refreshes forced by unknown key IDs are limited to one
  per 30 seconds.
- The guardian webhook caches its policy for a short interval instead of
  reading it (one API GET in CRD mode) on every request, and reports not ready
  until a configured policy has loaded.
- Gitea, Grafana, Loki, Prometheus, Tempo, Jaeger and Elasticsearch clients
  refuse redirects on every code path; `gitops-pr` refuses plain-http and
  credential-bearing repository and PR host URLs (loopback excepted).
- MCP HTTP sessions, the generic webhook's per-source rate table and the
  Sentry deduplication table are bounded.
- TLS certificate reloads watch the key file too and keep serving the previous
  pair while a rotation is half done; revocation lists still fail closed.
- Evidence Vault reads refuse symlinked bundles, and a key rotation interrupted
  by a crash no longer blocks the next one.
- GitOps manifest reads and writes go through an `os.Root` on the cloned
  repository, so a symlinked or swapped file can never be read or written
  outside it.
- `make security` runs gosec (also in CI). Fixes made for it: request-scoped
  goroutines and shutdowns derive their context with `context.WithoutCancel`,
  knowledge-graph queries pass ID lists as one `json_each` parameter instead
  of building `IN (?, ...)` lists, out-of-range int32 values saturate or are
  rejected instead of wrapping, and intentionally ignored cleanup errors are
  explicit.
- The metrics and A2A servers, with mTLS on, checked the client
  certificate revocation list and name allowlist only on full handshakes. A
  client whose certificate was revoked after it connected could still
  reconnect by resuming its TLS session. The checks now run on every
  handshake, including resumed ones.
- Jira credentials and the PagerDuty routing key are sent only over HTTPS
  (plain HTTP is accepted for loopback hosts only), and those requests no
  longer follow redirects, so a redirect cannot replay them to another URL.
- Secret files are checked again after opening, so swapping the path for a
  symlink between the permission check and the read is detected.

### Fixed

- Workload evidence now includes template CPU and memory requests, so
  `plan bump-cpu-request` works from real bundles; the plan schema now covers
  `bump-cpu-request` and `incidentId`, and the lab-approval schema
  `allowRollback`.
- Chart: with `operator.clusters`, the audit sink and telemetry probe flags
  were dropped. They are now passed in both modes; probes apply only to
  targets in the default cluster.
- Chart: the ServiceMonitor scraped over plain HTTP when `metrics.tls.enabled`
  was set; it now uses HTTPS and trusts the CA from a new
  `<release>-k8g-metrics-ca` ConfigMap, which `secretReaders` may read, so
  scrapers never need the Secret holding the TLS key.
- Chart: the Guardian webhook and operator Pods now carry the
  `kuma.io/sidecar-injection: disabled` label, and `NOTES.txt` describes what
  the release actually installs.
- An `Incident` whose target was changed reported the previous target's
  investigation result. Its child `Investigation` is now retargeted (the
  operator Role gains `update` on `investigations`), and only a result for
  the child's current spec is rolled up.
- Operator and other logr-based logs dropped no verbosity at debug level, so
  client-go could print full API request and response bodies. Levels above
  V(5) are now never written.
- `query loki` explains that log selectors need `--range --start --end`
  when Loki rejects an instant log query.
- The end-to-end scripts no longer show the first-run welcome message or
  write its marker to the developer's own state directory.
- A2A push notifications were never sent when `SetTaskPushNotificationConfig`
  arrived after the task had already finished. They are now sent at that
  point, exactly once per task.

- The operator collected nothing because its collector options left the object
  budget at zero; zero budgets now default to the CLI defaults.
- The default chart install failed its Job with "collection is partial";
  `--require-complete` now applies only when all cluster-scoped insights are
  granted.
- `scan --export` rejected bundles containing Events about cluster-scoped custom
  resources (such as Karpenter NodeClaims) and all-namespaces bundles with
  CoreDNS coverage.
- `ingress.missing-backend-service` fired for AWS Load Balancer Controller
  action backends (`use-annotation`).
- `pvc.pending` fired for claims waiting on a `WaitForFirstConsumer`
  StorageClass with no consuming Pod.
- Crash loops reported as `terminated` without a `CrashLoopBackOff` waiting
  reason were missed.
- Kuma mTLS expiry warned on every healthy short-lived certificate; the
  threshold now scales with certificate lifetime.
- `rbac can-i` ignored `-n` and always returned `UNKNOWN`; all-namespaces
  bundles now cover every namespace.
- Loki probes and `doctor` failed against Loki 3.x, which rejects instant log
  queries.
- An unreachable Prometheus aborted the whole command instead of becoming a
  report limitation.
- A2A `CancelTask` could report success for a task that had just finished.
