# K8G Helm chart

Runs K8G inside a cluster. The default `scan`, `api`, `metrics` and `a2a` modes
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

The Pod runs as UID/GID 65532 with a read-only root filesystem, seccomp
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
mutation route. Restart the Deployment after rotating the token.

## Authenticated Prometheus metrics

```bash
k8g metrics-token --file metrics-token.json
kubectl -n <namespace> create secret generic k8g-metrics-token --from-file=token.json=metrics-token.json
helm upgrade --install k8g-metrics charts/k8g -n <namespace> \
  --set mode=metrics --set metrics.existingSecret=k8g-metrics-token --wait
```

Exposes `k8g_findings_total`, `k8g_incidents_total`, `k8g_coverage_entries_total`
and `k8g_scan_complete`. By default no Service is created; enable
`metrics.service` (and `metrics.serviceMonitor` with the Prometheus Operator) to
scrape it in-cluster. TLS is opt-in.

A Grafana dashboard for these metrics ships in `dashboards/k8g-overview.json`
(Prometheus datasource chosen through its `datasource` variable). Import it
directly, or set `metrics.grafanaDashboard.enabled=true` to render it as a
ConfigMap labelled `grafana_dashboard: "1"` for the Grafana dashboard sidecar.

`mode` values are mutually exclusive per release; run one release per mode.

## A2A

```bash
k8g a2a-token --file a2a-token.json
kubectl -n <namespace> create secret generic k8g-a2a-token --from-file=token.json=a2a-token.json
helm upgrade --install k8g-a2a charts/k8g -n <namespace> --set mode=a2a \
  --set a2a.existingSecret=k8g-a2a-token --set a2a.publicURL=<advertised-url> --wait
```

The Agent Card is unauthenticated discovery metadata; JSON-RPC calls require the
token. Skills are `scan`, `incidents`, `investigate`, `plan` and
`query_incident_graph`; there is no execution or approval skill. The listener is
loopback-only unless a listen address and Service are configured. TLS is opt-in.
Push notification URLs must be https to a public address; list internal
receivers in `a2a.pushAllowHosts`.

## Operator

`operator.enabled=true` deploys a controller for the `Incident`,
`Investigation`, `GuardianPolicy` and `RemediationPlan` CRDs. With
`operator.replicas > 1` and `operator.leaderElection=true`, one replica holds a
Lease and another takes over when it stops. An `Incident` creates one child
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

`operator.probes` (Loki, Prometheus or Mimir with its `/prometheus` prefix,
Tempo) makes every `Investigation` also query the target's logs, metrics and
traces; `status.summary.externalProbes` records how many results each returned
or why it failed. `operator.auditSink` ships a signed copy of every remediation
audit record to an https receiver, which can store them immutably (for example
in S3 with Object Lock); an execution whose record cannot be shipped does not
proceed.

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
(`guardianWebhook.policyCRD`). The default `failurePolicy: Ignore` fails open;
`Fail` blocks every request matching the webhook rules during an outage. The
webhook only sees requests that go through admission and cannot protect against
a sufficiently privileged administrator.

## Logs

Every container logs to stderr at `log.level` (`debug`, `info`, `warn`,
`error`) in `log.format` (`pretty`, or `json` for log pipelines). Limits that
refuse work, timeouts, rejected credentials and 5xx answers are warnings.

## Network policy insight

- `networkPolicyInsight.enabled=true` adds a Role in `kube-system` with `get`
  on the network plugin DaemonSets only (`aws-node`, `kindnet`, `calico-node`, `cilium`,
  `antrea-agent`, `kube-router`, `weave-net`, `canal`). Scans then report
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

`networkPolicy.enabled=true` adds ingress rules for reachable listeners. Egress
stays open because API-server addressing differs between clusters. Enforcement
depends on the CNI.
