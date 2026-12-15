# K8G Helm chart

The default `scan`, `api`, `metrics` and `a2a` modes use a namespace-scoped,
read-only collector ServiceAccount and do not create ClusterRoles. Optional
features such as node insights, Kubernetes service-account authentication, the
operator and Guardian webhook can add cluster-scoped permissions or separate
identities. Review the selected values and rendered manifests before
installation; default-mode permissions do not describe every opt-in feature.

Build the image locally with `make image`, load it into kind, then install in
the namespace to inspect. This target keeps `make build`'s host-native CLI for
local token/setup commands and separately compiles static Linux binaries for
the Docker image (`IMAGE_GOARCH` overrides the Docker host architecture when
needed). The default `k8g:dev` is a local image, not a published image.

```bash
helm lint --strict charts/k8g
helm upgrade --install k8g charts/k8g -n demo --kube-context kind-k8g-lab \
  --wait --wait-for-jobs --timeout 120s
# Optional periodic observation (for review before applying):
helm template k8g charts/k8g -n demo --set schedule='*/5 * * * *'
```

The Job uses UID/GID 65532, a read-only root filesystem, seccomp RuntimeDefault,
no extra Linux capabilities, no privilege escalation and explicit resource limits.
Its projected ServiceAccount token is needed to read the API. Reports go to
container stdout; no external sink or persistence is configured.

Collection uses `--require-complete`; missing permissions fail the Job rather than
marking a partial scan as complete. Findings alone do not fail it. CronJob
concurrency is Forbid. TTL cleans one-shot Jobs after 24 hours. Helm upgrades
create a new revision-named Job; old completed Jobs expire independently.

The namespace boundary is enforced by RBAC. NetworkPolicy is not installed by
this chart: API endpoint routing and CNI behavior vary. K8G's model path is off;
configure an environment-specific egress policy before treating network access as
restricted. No general runtime enforcement is claimed.

Every Pod template this chart creates (Job/CronJob, `mode=api`/`metrics`/`a2a`)
carries `sidecar.istio.io/inject: "false"`, `linkerd.io/inject: disabled`
annotations and a `kuma.io/sidecar-injection: disabled` **label** (Kuma >=
2.11 only reads this key as a label, not an annotation -- confirmed for real
against a live Kuma 3.0.1 install; an annotation-only opt-out is silently
ineffective). K8G talks to the Kubernetes API server directly via client-go
and never needs a mesh data-plane proxy, so a cluster that auto-injects
sidecars by namespace default cannot turn the one-shot scan Job into a Pod
that never completes (sidecars that never exit on their own are a well-known
way this breaks Kubernetes Jobs specifically) or add an unnecessary proxy to
the long-running API/metrics/A2A Deployments.

**One real limitation this opt-out cannot fix, confirmed for real**: if the
target namespace itself carries a namespace-wide `kuma.io/sidecar-injection:
enabled` label, Kuma's own precedence rules make that namespace-wide setting
win over any Pod-level `disabled` label -- there is no Pod-level override
that can force an opt-out in that specific configuration. If your Kuma mesh
enables injection namespace-wide for the namespace you want to scan, deploy
this chart's `mode=scan` Job/CronJob into a separate namespace without that
label instead. Separately, Kuma's traditional iptables-based sidecar
injection needs its init container to run as root, which conflicts directly
with this chart's own enforced non-root, fixed-UID Pod `securityContext` --
confirmed for real, a Kuma-meshed `mode=api`/`metrics`/`a2a` Deployment using
this chart currently fails to inject for that reason, independent of any
cluster-wide Kyverno/OPA/PSS policy.

## Authenticated API deployment

Create an explicit API token and install a separate API release:

```bash
./bin/k8g api-token --file .cache/api-token.json
kubectl --context kind-k8g-lab -n demo create secret generic k8g-api-token \
  --from-file=token.json=.cache/api-token.json
helm upgrade --install k8g-api charts/k8g -n demo --kube-context kind-k8g-lab \
  --set mode=api --set api.existingSecret=k8g-api-token --wait --timeout 120s
kubectl --context kind-k8g-lab -n demo port-forward deployment/k8g-api-k8g 8099:8099
```

No Service or ingress is created: the application binds to pod loopback and is
reached through an explicitly authorized port-forward. Its namespace is fixed at
startup. Readiness/liveness use the binary's authenticated `api-health` command.
The Secret is projected read-only to the trusted pod group (0440); token reads
are confined to that volume directory. The API has no approver key, executor
credential or mutation route. Token changes require a Deployment restart because
the server reads credentials at startup. API and scan scheduling are mutually
exclusive modes; a separate release keeps existing scheduled diagnostics running.

## Authenticated Prometheus metrics deployment

Same shape as the API deployment, for a Prometheus-format `/metrics` endpoint:

```bash
./bin/k8g metrics-token --file .cache/metrics-token.json
kubectl --context kind-k8g-lab -n demo create secret generic k8g-metrics-token \
  --from-file=token.json=.cache/metrics-token.json
helm upgrade --install k8g-metrics charts/k8g -n demo --kube-context kind-k8g-lab \
  --set mode=metrics --set metrics.existingSecret=k8g-metrics-token --wait --timeout 120s
kubectl --context kind-k8g-lab -n demo port-forward deployment/k8g-metrics-k8g 8098:8098
```

No Service, ingress or ServiceMonitor is created; point an existing Prometheus
at it through an authorized port-forward or your own scrape configuration.
Readiness/liveness use `metrics-health`. `mode=scan`, `mode=api`, `mode=metrics`
and `mode=a2a` are mutually exclusive per release; run separate releases to
keep more than one running at once.

## Optional components

### A2A mode

The authenticated A2A server is a separate read-only deployment mode. Create its token with `./bin/k8g a2a-token --file .cache/a2a-token.json`, put the token in a Kubernetes Secret as `token.json`, and install with `--set mode=a2a --set a2a.existingSecret=<secret> --set a2a.publicURL=<advertised-url>`. The Agent Card is unauthenticated discovery metadata; JSON-RPC calls use the token. The listener and Service are loopback-only/disabled by default. Configure a reachable listen address and Service explicitly when required, or use a port-forward. This mode exposes no execution or approval route. TLS is opt-in; when enabled, clients must trust the chart-generated CA.

### Optional operator and Guardian webhook

`operator.enabled=true` deploys the separate controller process; it is independent of the CLI scan/API modes. Incident and Investigation reconciliation uses the configured collector identity. RemediationPlan execution remains disabled unless its separate remediation option is enabled, which requires its own policy, signing key, executor and verifier credentials. Multi-cluster settings use per-cluster configuration and credentials. These settings expand the chart's permissions and must be reviewed as an execution deployment, not as the default read-only collector.

`guardianWebhook.enabled=true` deploys a separate admission webhook and its admission configuration. It enforces the configured rules and scope; it does not intercept clients that bypass Kubernetes admission or protect itself from a sufficiently privileged cluster administrator. Review its policy, failure mode, TLS material and scope before enabling it. It is not enabled by the default scan/API/A2A modes.

### Optional NetworkPolicy

`networkPolicy.enabled=true` installs defense-in-depth ingress rules for supported reachable listeners. Egress remains open because API-server addressing varies by cluster. NetworkPolicy behavior depends on the cluster CNI; rendering the policy does not prove that traffic is restricted.
