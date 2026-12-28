# K8G Helm chart

Runs K8G inside a cluster. The default `scan`, `api`, `metrics`, `a2a` and
`otlp-receive` modes
use a namespace-scoped, read-only ServiceAccount and create no ClusterRoles.
Opt-in features (node, storage and RBAC insight, Kubernetes service-account
authentication, the operator, the Guardian webhook) add cluster-scoped
permissions or separate identities. Review the selected values and the rendered
manifests before installing.

CI installs it on kind with Kubernetes 1.37; it has also been
validated on Amazon EKS 1.37 with Karpenter, EKS Auto Mode storage and the AWS
Load Balancer Controller.

## Scan Job

```bash
make image   # builds k8g:dev; push it to your registry or load it into kind
helm lint --strict charts/k8g
helm upgrade --install k8g charts/k8g -n <namespace> --kube-context <context> \
  --set image.repository=<registry>/k8g --set image.tag=<tag> \
  --wait --wait-for-jobs --timeout 120s
kubectl -n <namespace> logs job/k8g-k8g-1        # JSON report
```

Add `--set schedule='*/5 * * * *'` for a CronJob instead of a one-shot Job.

The Pod runs as UID/GID 65532 (external analyzer sidecars as UIDs of their
own in group 65532, see below) with a read-only root filesystem, seccomp
`RuntimeDefault`, no capabilities, no privilege escalation and explicit
resource limits. Reports go to container stdout and operational logs to
stderr (silent at the default `log.level=info`); nothing is persisted or sent
elsewhere. CronJob concurrency is `Forbid`, and finished Jobs expire after 24
hours.

**Completeness.** With `nodeInsight`, `storageInsight` and `rbacInsight` all
enabled, the scan uses `--require-complete`: a missing permission fails the Job
instead of producing a partial report that looks complete. A namespace-only
install (the default) cannot read cluster-scoped objects, so its report is
`partial` by design and the Job still succeeds. Findings never fail the Job.

**Optional collectors.** `certManager`, `policyReports`, `trivyReports`,
`gatewayAPI`, `vpa`, `kumaMeshInsight`, `gatekeeperConstraints`, `fluxcd` and
`schedulingSimulation` each enable one collector and only the RBAC it needs.
Enable only the ones whose CRDs are installed.

### Live metrics in the scan Job

Set `prometheusProbe.endpoint` to a Prometheus-compatible URL reachable from the
cluster (for Mimir, include the `/prometheus` prefix) to add CPU/memory
saturation, rightsizing and PVC capacity findings:

```bash
helm upgrade --install k8g charts/k8g -n <namespace> \
  --set prometheusProbe.endpoint=http://mimir-gateway.observability.svc/prometheus
```

The backend must already scrape cAdvisor, kube-state-metrics and kubelet volume
stats. An unreachable endpoint is recorded as a report limitation and does not
fail the Job.

### Probe tenant and auth headers

A multi-tenant backend (`X-Scope-OrgID` on Mimir, Loki or Tempo) or an
authenticated gateway needs extra request headers. `prometheusProbe`,
`api.probes` and `operator.probes` take them per backend, and each header goes
only to its own endpoint:

- `headers` holds non-secret headers such as a tenant ID; they become
  `--<backend>-header` arguments, so `Authorization`, `Proxy-Authorization`
  and `Cookie` are refused there.
- `headersSecret.existingSecret` names a Secret whose keys hold `Key: Value`
  lines; set `headersSecret.key` (scan Job) or `headersSecret.<backend>Key`
  (API, operator) to the key. It is mounted read-only (0440) and passed as
  `--<backend>-header-file`.

```bash
kubectl -n <namespace> create secret generic k8g-probe-headers \
  --from-literal=mimir='Authorization: Bearer <token>'
helm upgrade --install k8g charts/k8g -n <namespace> \
  --set prometheusProbe.endpoint=http://mimir-gateway.observability.svc/prometheus \
  --set-json 'prometheusProbe.headers={"X-Scope-OrgID":"team-a"}' \
  --set prometheusProbe.headersSecret.existingSecret=k8g-probe-headers \
  --set prometheusProbe.headersSecret.key=mimir
```

### External analyzers

`externalAnalyzers.analyzers` adds your own checks to the scan Job or CronJob
without rebuilding K8G ([protocol and security model](../../docs/external-analyzers.md)).
Each entry becomes a native sidecar (an init container with
`restartPolicy: Always`) that serves gRPC on
`/var/run/k8g-analyzers/<name>/<name>.sock`, passed to it as `ANALYZER_SOCKET`:

```yaml
externalAnalyzers:
  analyzers:
    - name: owner-label
      image: registry.example.com/owner-label-analyzer@sha256:<digest>
```

- Each sidecar runs as a UID of its own: `runAsUser`, or 65540 plus its
  index. UIDs must be unique and never 65532, the UID of K8G's own
  containers (scanner and learned sidecar); the name `learned` is reserved.
  Sidecars run in group 65532 with a read-only root filesystem and no
  capabilities.
- Each socket lives in an emptyDir mounted by that sidecar and the scanner
  only, so no sidecar can reach another's socket. The scanner passes
  `--external-analyzer-uid=<name>=<UID>` and refuses a socket not owned by
  that UID or, on Linux, served by a process of another UID (SO_PEERCRED);
  the analyzer is reported unavailable with reason
  `external-analyzer-untrusted-peer`.
- The analyzer must create its socket connectable by group 65532 (mode 0660:
  umask 0007, or chmod after bind). With the common umask 0022 the socket is
  0755 and the scanner cannot connect.
- With at least one analyzer, the Pod disables token automounting and mounts
  the ServiceAccount token into the scanner only. Sidecars get no Kubernetes
  credentials and see only the minimized evidence K8G sends them.
- Findings appear as `ext.<name>.<rule>`, marked advisory. `timeout`,
  `maxFindings`, `maxSeverity` and `concurrency` map to the
  `--external-analyzer-*` flags. `maxSeverity` is empty by default: an
  incident's severity then comes from built-in findings, and one made only
  of advisory findings is at most `warning`; `critical` trusts the analyzers
  like K8G's own (see docs/external-analyzers.md). An
  analyzer that fails or times out becomes unavailable coverage and a report
  limitation; the Job still completes.
- The api, metrics, A2A and operator modes do not run external analyzers.

### Learned packs

`learned.enabled` serves what K8G learned about the cluster
([learning](../../docs/learning.md)) to the scan Job or CronJob. A native
sidecar runs `k8g learn serve` from the K8G image with the packs of
`learned.existingClaim` mounted read-only:

```yaml
prometheusProbe:
  endpoint: http://prometheus.monitoring.svc:9090
learned:
  enabled: true
  existingClaim: k8g-learned
  packs: [cluster]
  build:
    schedule: "0 3 * * 0"
    timezone: America/Sao_Paulo
    series:
      - restarts=sum(increase(kube_pod_container_status_restarts_total[1h]))
      - running-pods=max_over_time(sum(kube_pod_status_phase{phase="Running"})[1h:5m])
    explains:
      - restarts=pod.crash
```

- The sidecar runs as UID 65532, like the scanner and the build CronJob
  that writes the packs it must own. It gets no ServiceAccount token and
  listens on a 0660 socket in a 0750 directory it creates in an emptyDir
  only it and the scanner mount; the scanner checks the socket and its
  server against UID 65532, which no external analyzer sidecar may use.
  Only the analyzer named `learned` may attach routine context, so another
  sidecar cannot pass for it. The scanner never mounts the claim.
- Findings appear as `ext.learned.local.<name>`, and findings at a learned
  routine hour carry `learned` context. Nothing is hidden and no severity
  changes; `learned.enabled: false` is the same as `--learned off`.
- `learned.disable` leaves entries out (`routine:restarts`, `local.<name>`)
  without rebuilding the pack.
- `learned.build.schedule` adds a CronJob that rebuilds `packs[0]` from
  `prometheusProbe.endpoint` and its headers: Prometheus queries only, no
  Kubernetes credentials, no model. Each run writes a new generation; the
  sidecar picks it up on its next start or reload. Without a schedule, build
  the pack elsewhere and copy it into the claim as UID 65532, directories
  0700 and files 0600.
- `learned.signing` and `learned.verify` are this cluster's own signing
  declarations, independent of any laptop's config: `on` signs the
  CronJob's generations with the key in `existingSecret` (mounted 0440 into
  the builder only), `required` serves only generations signed by one of
  `publicKeys`, and `off` (the default) is the explicit choice not to.
  Whenever `learned.enabled` is set, a Secret or keys declared while the
  mode is `off` fail the install, as does a mode that needs one without it;
  `signing.mode: on` also needs a build schedule, the only writer it signs.
- `learned.build.timezone` is required with a schedule: routines keep the
  zone's name, so every reader judges the same hours.
- `externalAnalyzers.timeout`, `maxFindings`, `maxSeverity` and
  `concurrency` apply to the learned sidecar too. `learned` does nothing
  outside `mode: scan`.
- The CronJob mounts the claim read-write, so a ReadWriteOnce claim needs it
  and the scan Pods on one node; prefer ReadWriteMany. It sets
  `fsGroupChangePolicy: OnRootMismatch` so the kubelet does not make pack
  files group-writable, which K8G refuses. The scan Pod mounts the claim
  read-only, so the kubelet never changes it.

## Pod placement

`nodeSelector`, `tolerations` and `affinity` apply to every Pod the chart
creates. For example, to run on a node pool tainted `dedicated=infra:NoSchedule`:

```bash
helm upgrade --install k8g charts/k8g -n k8g --create-namespace \
  --set nodeSelector.role=infra \
  --set 'tolerations[0].key=dedicated' --set 'tolerations[0].value=infra' \
  --set 'tolerations[0].effect=NoSchedule'
```

## Service meshes

Every Pod template carries `sidecar.istio.io/inject: "false"`,
`linkerd.io/inject: disabled` and the label `kuma.io/sidecar-injection:
disabled` (Kuma 2.11+ reads it only as a label). K8G talks to the API server
directly and never needs a sidecar, and a sidecar that never exits would keep a
Job from completing. The api, metrics and a2a Deployments follow
`meshInjection`, which can request a sidecar instead.

Two Kuma cases cannot be overridden from the Pod: a namespace labeled
`kuma.io/sidecar-injection: enabled` wins over the Pod label, and Kuma's
iptables init container needs root, which the chart's non-root
`securityContext` forbids. Install the chart in a namespace without
namespace-wide injection.

### Meshing the API, metrics or A2A Deployments

The scan Job always opts out. For the long-running modes, `meshInjection`
selects `disabled` (default), `enabled` (request a sidecar) or `unset` (leave
the decision to the namespace).

- **Istio and Linkerd:** `meshInjection=enabled` works with the default
  loopback listeners.
- **Kuma:** run the control plane in CNI mode (`cni.enabled=true` in the
  `kuma` Helm chart). The CNI plugin sets up traffic redirection, so the
  root-only `kuma-init` container is not injected and the chart's non-root Pods
  can join the mesh. Kuma forwards inbound traffic to the Pod IP, not to
  loopback: use `mode=a2a` with an explicit listen address and Service, or keep
  the API and metrics modes outside the mesh and reach them by port-forward.
  Without CNI mode (iptables), keep `meshInjection=disabled`.

A non-loopback `metrics.listenAddress` or `a2a.listenAddress` needs TLS
(`metrics.tls.enabled`, `a2a.tls.enabled`). When the mesh sidecar encrypts the
traffic instead, declare it with `metrics.allowPlaintextListen: true` (or
`a2a.allowPlaintextListen`); the chart refuses to render plain HTTP on a
routable address without one of the two, and refuses both at once.

The TLS pair of `metrics.tls`, `a2a.tls` and the Guardian webhook (without
cert-manager) is generated once and then reused through Helm `lookup`. Tools
that render with `helm template`, such as Argo CD, cannot look it up: every
sync generates a new CA, which breaks clients that pinned the old one and,
for the webhook, leaves a window where the API server and the Pod disagree
until the Pod reloads the new Secret. With such tools use
`guardianWebhook.certManager.enabled=true` for the webhook and mesh mTLS
(`allowPlaintextListen`) or loopback for metrics and a2a. `helm upgrade` and
Flux (which runs Helm itself) keep the pair.

The opt-out labels are validated against Kuma 3.0 in iptables mode; Kuma CNI
mode follows the upstream behavior described above.

## Authenticated API

```bash
k8g api-token --file api-token.json
kubectl -n <namespace> create secret generic k8g-api-token --from-file=token.json=api-token.json
helm upgrade --install k8g-api charts/k8g -n <namespace> \
  --set mode=api --set api.existingSecret=k8g-api-token --wait
kubectl -n <namespace> port-forward deployment/k8g-api-k8g 8099:8099
```

The server binds to Pod loopback and is reached through an authorized
port-forward; no Service or Ingress is created. Its namespace is fixed at
startup, and probes use the authenticated `api-health` command. The token Secret
is mounted read-only (0440). The API has no approval key, executor credential or
mutation route. Restart the Deployment after rotating the token. The Deployment
runs one replica: a port-forward reaches a single Pod, so more replicas would
never receive a request.

Each Pod serves at most two diagnostic requests at a time and two per second
(excess requests get `429`). It is sized for interactive tools, not for a
dashboard polling every few seconds: put a cache in front of it, or use
`mode=metrics` for numbers that are scraped.

## Authenticated Prometheus metrics

```bash
k8g metrics-token --file metrics-token.json
kubectl -n <namespace> create secret generic k8g-metrics-token --from-file=token.json=metrics-token.json
helm upgrade --install k8g-metrics charts/k8g -n <namespace> \
  --set mode=metrics --set metrics.existingSecret=k8g-metrics-token --wait
```

Exposes findings, incidents and coverage by severity or status, findings per
rule, scan completeness, objects, time and duration, and the version (see
[docs/dashboards.md](../../docs/dashboards.md#metrics)). By default no Service is created; enable
`metrics.service` (and `metrics.serviceMonitor` with the Prometheus Operator) to
scrape it in-cluster. TLS is opt-in. The Deployment runs one replica: each
replica collects the whole scope, so more would multiply the API server load
and publish duplicate series; a restart only leaves a gap in the scrape.

A Grafana dashboard for these metrics ships in `dashboards/k8g-overview.json`
(Prometheus datasource chosen through its `datasource` variable). Import it
directly, or set `metrics.grafanaDashboard.enabled=true` to render it as a
ConfigMap labelled `grafana_dashboard: "1"` for the Grafana dashboard sidecar,
annotated `grafana_folder: K8G`. [docs/dashboards.md](../../docs/dashboards.md)
describes its panels and how to check that each one has data.

`mode` values are mutually exclusive per release; run one release per mode.

## A2A

```bash
k8g a2a-token --file a2a-token.json
kubectl -n <namespace> create secret generic k8g-a2a-token --from-file=token.json=a2a-token.json
helm upgrade --install k8g-a2a charts/k8g -n <namespace> --set mode=a2a \
  --set a2a.existingSecret=k8g-a2a-token --set a2a.publicURL=<advertised-url> --wait
```

The Agent Card is unauthenticated discovery metadata; JSON-RPC calls require the
token. Skills are `scan`, `incidents`, `investigate`, `plan`,
`query_incident_graph`, `search_runbooks` and `describe_rule`; there is no
execution, approval, feedback or training skill. The listener is
loopback-only unless a listen address and Service are configured; a routable
listen address needs `a2a.tls.enabled` or, behind mesh mTLS,
`a2a.allowPlaintextListen: true`.
Push notification URLs must be https to a public address; list internal
receivers in `a2a.pushAllowHosts`. Tasks are kept in memory, at most 256 per
Pod (oldest evicted first), and are lost on restart; clients that need a
durable record should store the task result themselves or use push
notifications. For the same reason the Deployment runs one replica: a second
one would not know the first one's tasks.

## Operator

`operator.enabled=true` deploys a controller for the `Incident`,
`Investigation`, `GuardianPolicy` and `RemediationPlan` CRDs. With
`operator.replicas > 1` (leader election is then always on), one replica holds
a Lease and another takes over when it stops; the chart then also adds a
PodDisruptionBudget (`operator.podDisruptionBudget`, `minAvailable: 1`) so a
node drain cannot stop every replica at once. An `Incident` creates one child
`Investigation` and rolls its result up into its own status. `RemediationPlan`
execution stays disabled unless `operator.remediation` is configured with its
own policy, signing key and executor/verifier credentials. `spec.operation` is
one of the typed operations in
[remediation operations](../../docs/remediation-operations.md); the chart
grants no write access to Deployments, StatefulSets, DaemonSets or HPAs;
execution uses the separate executor credentials. To keep the signing key in a
KMS, HSM or Vault, store an external signer config in the same Secret and set
`operator.remediation.signerConfigFile` (per cluster:
`operator.clusters[].remediation.signerConfigFile`) instead of relying on
`keyFile`; the signer command must be present in the image, which means a
derived image because k8g is built `FROM scratch`. See
[approval keys](../../docs/security/approval-keys.md). Policies that require
several approvers cannot be used for automatic remediation, so the operator
refuses them.

An `Investigation` or `RemediationPlan` only reads about or acts on objects in
its own namespace. Leave `spec.target.namespace` empty or set it to the
resource's own namespace: any other value is refused before anything is
collected or drafted (status message prefixed `TargetNamespaceMismatch`), and
the target is resolved by namespace, kind and name, never by kind and name
across namespaces. An `Investigation` also analyzes only that namespace's
evidence plus cluster-scoped objects such as Nodes (and their Events); to
investigate a Node, leave `spec.target.namespace` empty. A `RemediationPlan`
must be created in the namespace its cluster's remediation policy covers; in
any other namespace it is `Rejected` with `PolicyNamespaceMismatch`. An
`Incident` passes its target to its child `Investigation`, so the same rule
applies to it. There is no cross-namespace mode: grant `create` on
`remediationplans` only in the policy's namespace, to the people allowed to
trigger its pre-approved actions.

`operator.probes` (Loki, Prometheus or Mimir with its `/prometheus` prefix,
Tempo) makes every `Investigation` also query the target's logs, metrics and
traces; `status.summary.externalProbes` records how many results each returned
or why it failed. Its `headers` and `headersSecret` add tenant and auth headers
(see [probe tenant and auth headers](#probe-tenant-and-auth-headers)). `operator.auditSink` ships a signed copy of every remediation
audit record to an https receiver, which can store them immutably (for example
in S3 with Object Lock); an execution whose record cannot be shipped does not
proceed.

Remediation requires `operator.remediation.statePVC.existingClaim` (per
cluster: `operator.clusters[].remediation.statePVC`): a PVC holding the state
directory created by `k8g lab-remediate init`, with cooldowns, budgets, nonces
and the local audit log. Rendering fails without it, because the operator
refuses to start when that directory is missing and the root filesystem is
read-only. Without `operator.auditSink` the audit log exists only on that PVC;
the release notes warn about it. When a `remoteEndpoint` is set, rendering
fails without `operator.auditSink.url`, because whoever controls the PVC
can rewrite the local log; declare `operator.auditSink.required: "off"` to
accept that explicitly, or `"on"` to require a sink for every cluster.

The kubelet gives that volume the Pod's `fsGroup` (65532) with group read and
write on every file, so the chart passes `--remediation-state-group-id=65532`:
the operator then accepts group permissions on the state directory and its
files only for that group, and never permissions for others. A state
directory reached any other way stays owner-only (0700).

Plans are drafted from what the verifier credentials read, and a policy is
bound to the API server address and CA it was created against. Write the
executor and verifier kubeconfigs with the address the operator Pod reaches
(and name it as `remoteEndpoint` when it is not loopback) before running
`k8g lab-remediate init`: the operator refuses to start when the verifier
reaches a different address or CA than the policy names.

The executor's limits live in the target cluster: apply the
`cluster-guard.yaml` that `k8g lab-remediate init` wrote (executor Role and
a ValidatingAdmissionPolicy keyed on the executor's username) in each
cluster the operator remediates. When a `remoteEndpoint` is set, the
operator checks before every execution that this guard is applied and
matches the policy, and refuses otherwise; `operator.clusterGuard.required`
declares `"on"` (every cluster) or `"off"` (never check). See
[cluster guard](../../docs/remediation-operations.md#cluster-guard).

Reconciles run one at a time per controller by default
(`operator.maxConcurrentReconciles`); Incidents and Investigations queue up
behind a slow collection. Raising it lets several Investigations collect at
once, and each holds its own collection in memory (see
[Sizing](#sizing)).

Helm installs CRDs but never removes them; delete them explicitly after
uninstalling.

## Guardian admission webhook

`guardianWebhook.enabled=true` deploys a validating admission webhook with a
chart-generated CA and leaf certificate. With cert-manager installed,
`guardianWebhook.certManager.enabled=true` issues the certificate instead
(from a chart-created CA, or from `certManager.issuerRef`), renews it before
expiry and keeps the `caBundle` current through the cainjector; the webhook
reloads the renewed pair without restarting. The webhook reports ready only
after its policy has loaded. Set the rules with
`--set-file guardianWebhook.policy=<file>` or a `GuardianPolicy` CRD
(`guardianWebhook.policyCRD`). A policy file is capped at 1 MiB, and one that
is empty or has no rules is rejected unless it says `allowEmpty: true`; a
rejected reload logs an error and keeps the last good policy. The webhook only
sees requests that go through admission and cannot protect against a
sufficiently privileged administrator.

The webhook starts in `mode: shadow`: it logs the requests it would deny and
allows them. Review those log lines, then set `guardianWebhook.mode=enforce`.
The mode is read from the `<release>-k8g-guardian-webhook-mode` ConfigMap on
every request, so setting its `mode` key to `disabled` stops enforcement at
once, without a restart (the install notes print the command). The release
namespace is never sent to the webhook (`namespaceSelector`), so it cannot
block upgrading, rolling back or uninstalling K8G;
`guardianWebhook.excludeNamespaces` excludes more. `guardianWebhook.rules`
must name exact API groups, resources and operations: rendering fails on a
wildcard, so the webhook never sees unrelated requests.

The default `failurePolicy: Ignore` fails open: while no replica is reachable,
the matched operations are allowed. `Fail` blocks every matching request during
an outage instead. Before switching to `Fail`:

- run `guardianWebhook.replicas >= 2` (rendering fails with fewer). From two
  replicas on, the chart adds a PodDisruptionBudget
  (`guardianWebhook.podDisruptionBudget`, `minAvailable: 1`) so a node drain
  evicts one replica at a time; spread the replicas across nodes with
  `affinity`;
- use `guardianWebhook.certManager.enabled=true`, especially with GitOps tools
  that render with `helm template` (each render generates a new certificate);
- alert on the webhook Deployment's available replicas;
- run `enforce` with `Ignore` first, so the policy is proven before an outage
  can block anything.

`guardianWebhook.resources` sets the webhook container's requests and limits
(default 10m/16Mi requested, 200m/64Mi limit); its memory does not grow with
cluster size, and `GOMEMLIMIT` follows the memory limit. Each replica reads and
evaluates at most `guardianWebhook.maxInFlight` (default 4) AdmissionReviews at
once; a review that finds every slot busy for one second gets `429`, so
`failurePolicy` decides, and the webhook logs a warning. A worst-case review (a
1 MiB UPDATE matched by `diffPredicates`) can buffer about 9 MiB: raise the
memory limit with `maxInFlight`, or add replicas. A review body must arrive
within 2 seconds and is read before a slot is taken, so slow clients cannot
hold slots. Bodies being read are charged by bytes received to two budgets:
bodies up to 64 KiB (every ordinary review) share 4 MiB (512 KiB per source
IP), larger ones share 8 MiB (3 MiB per source IP); a request beyond its
budget gets `429`. Clients stalling large bodies cannot crowd out ordinary
reviews, but many sources stalling many small bodies still can.

The webhook does not authenticate its callers unless it is started with
`--client-ca` (the API server must then present a client certificate through
its `WebhookAdmission` configuration, which managed control planes usually do
not allow). Without it, anyone who can reach port 8443 can submit
AdmissionReviews: they cannot change what the API server admits, but they
appear in the decision log, whose lines carry `remoteAddr` and
`clientAuthenticated: false`, and they can load the webhook until real reviews
get `429`, which `failurePolicy: Ignore` admits. The chart does not restrict
the port by default: set `networkPolicy.guardianWebhookFrom` to the control
plane's (and nodes', for probes) CIDRs, and use `--client-ca` where the
control plane allows it. `GET /status` reveals whether enforcement is on, so
it answers `403` unless the webhook runs with `--status-token-file` (query it
with `k8g guardian-webhook status --token-file`) or `--client-ca` (query it
with `--cert`/`--key`); the chart sets neither. `k8g doctor` checks it with
`--guardian-webhook-token-file` or `--guardian-webhook-cert`/`-key`.

## Logs

Every container logs to stderr at `log.level` (`debug`, `info`, `warn`,
`error`) in `log.format` (`pretty`, or `json` for log pipelines). Limits that
refuse work, timeouts, rejected credentials and 5xx answers are warnings.

## Network policy insight

- `networkPolicyInsight.enabled=true` adds a Role in `kube-system` with `get`
  on the network plugin DaemonSets only (`aws-node`, `kindnet`,
  `calico-node`, `cilium`, `antrea-agent`, `kube-router`, `weave-net`,
  `canal`). Scans then report
  `networkpolicy.not-enforced` when policies exist but nothing enforces them.
- `ciliumPolicies.enabled=true` collects CiliumNetworkPolicies and, through a
  ClusterRole limited to that resource, CiliumClusterwideNetworkPolicies.
- `calicoPolicies.enabled=true` collects Calico NetworkPolicies
  (`crd.projectcalico.org/v1`) and, through a ClusterRole limited to those
  resources, GlobalNetworkPolicies and Tiers.
- `antreaPolicies.enabled=true` collects Antrea NetworkPolicies
  (`crd.antrea.io/v1beta1`) and, through a ClusterRole limited to those
  resources, ClusterNetworkPolicies and Tiers.
- `k8g reach` combines the collected policies the way the enforcing plugin
  does; enable `networkPolicyInsight` so it can tell which plugin that is
  (see `docs/network-reachability.md` in the repository).

## NetworkPolicy

`networkPolicy.enabled=true` adds a NetworkPolicy for the scan, api, metrics,
a2a or otlp-receive Pods of the release: ingress is denied except to a
reachable metrics, a2a or otlp-receive listener, from any source unless
`networkPolicy.ingressFrom` lists peers (for example the namespace Prometheus
runs in). With the operator or the Guardian webhook enabled, each gets its
own NetworkPolicy too:

- the operator accepts ingress only on its health port (8081; metrics stay on
  loopback) and uses `networkPolicy.egress`;
- the webhook accepts ingress only on 8443, from any source unless
  `networkPolicy.guardianWebhookFrom` lists peers (the API server is not a Pod
  that selectors can match, and managed control planes call webhooks from
  addresses that can change; if you list the control plane's CIDRs, add the
  node CIDRs for the readiness probe). It gets no egress unless
  `guardianWebhook.policyCRD` is enabled, which needs the API server through
  `networkPolicy.egress`.

Egress comes from `networkPolicy.egress`, which defaults to `[{}]` (allow all)
because the API server address differs between clusters. To restrict it, replace it with
rules for the API server endpoints, DNS and every endpoint configured in
values:

```yaml
networkPolicy:
  enabled: true
  egress:
    # kubectl get endpointslices -n default -l kubernetes.io/service-name=kubernetes
    - to: [{ipBlock: {cidr: 10.0.0.10/32}}]
      ports: [{port: 443, protocol: TCP}]
    - to: [{namespaceSelector: {}, podSelector: {matchLabels: {k8s-app: kube-dns}}}]
      ports: [{port: 53, protocol: UDP}, {port: 53, protocol: TCP}]
    - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: observability}}}]
```

An empty list is rejected because it would cut K8G off from the API server.
On EKS the API server endpoints are the control plane ENIs in your VPC. Some
CNIs evaluate traffic to the API server before or after NAT differently; check
that the scan still completes after applying the policy. Enforcement depends
on the CNI.

## Sizing

Every collection stops at `maxObjects` (default 10000) or at a 5 MiB budget of
minimized evidence, whichever comes first. The resource that reaches the
budget reports `object-budget-exhausted` or `evidence-byte-budget-exhausted`
in its coverage, and resources not yet collected report
`collection-budget-exhausted`. A collection across all namespaces of about
5,000 Pods that hits the evidence budget peaks at roughly 45 MiB of Go heap,
so the default `resources` (64Mi requested, 256Mi limit) covers the scan Job
and the api, metrics and a2a Deployments on large clusters. The operator holds
one collection per concurrent Investigation plus its cache of K8G custom
resources: give it about 128Mi plus 64Mi per `maxConcurrentReconciles`
through `operator.resources`, which replaces the top-level `resources` for the
operator Pod when set.

## Production checklist

- **Image.** Build from an audited commit (`make image`), run `govulncheck
  ./...`, `make security` and an image scanner, push to your registry and set
  `image.digest`. The release notes warn while the image is not pinned.
- **Start read-only.** Use `mode=scan` or the operator with
  `operator.remediation.enabled=false`. Keep `connectivityProbe.exec`,
  `dedicatedPod` and `ephemeral` disabled (the default): they grant
  `pods/exec`, Pod create/delete or `pods/ephemeralcontainers` and bypass the
  read-only transport. Enable only the cluster-scoped insights you need; they
  grant get/list only.
- **Network.** Enable `networkPolicy` with explicit `networkPolicy.egress`
  rules. Keep metrics and a2a on loopback, or use `metrics.tls`/`a2a.tls` or
  mesh mTLS (with `allowPlaintextListen: true`) when exposing them.
- **Guardian webhook.** Follow the `Fail` prerequisites in
  [Guardian admission webhook](#guardian-admission-webhook).
- **Remediation.** Provide `statePVC` and an `operator.auditSink` backed by
  immutable storage.
- **Workstations and pipelines.** `--allow-exec-auth` runs the kubeconfig's
  credential plugin with the user's OS privileges; use it only with trusted
  kubeconfigs.
