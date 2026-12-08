# K8G Helm chart

This chart runs the CLI as a Job, CronJob or authenticated read-only API. It creates
one ServiceAccount, a namespace Role and RoleBinding. There are no ClusterRoles,
write verbs, Secret reads, privileged containers, host mounts or Docker sockets.
Discovery uses Kubernetes' ordinary authenticated discovery permissions.

Build the image locally (`make image`), load it into kind, then install in the
namespace to inspect. The default `k8g:dev` is a local image, not a published image.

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

Every Pod template this chart creates (Job/CronJob, `mode=api`, `mode=metrics`)
carries `sidecar.istio.io/inject: "false"`, `linkerd.io/inject: disabled` and
`kuma.io/sidecar-injection: disabled`. K8G talks to the Kubernetes API server
directly via client-go and never needs a mesh data-plane proxy, so a cluster
that auto-injects sidecars by namespace default cannot turn the one-shot scan
Job into a Pod that never completes (sidecars that never exit on their own are
a well-known way this breaks Kubernetes Jobs specifically) or add an
unnecessary proxy to the long-running API/metrics Deployments. These are plain
annotations, not a dependency on any specific mesh being installed or absent.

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
Readiness/liveness use `metrics-health`. `mode=scan`, `mode=api` and
`mode=metrics` are mutually exclusive per release; run separate releases to
keep more than one running at once.
