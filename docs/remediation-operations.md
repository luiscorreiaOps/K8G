# Remediation operations

The remediation engine executes only the typed operations below. Each one is
drafted by `k8g plan <operation>` (or a `RemediationPlan`), carries its exact
JSON Patch, needs a target in the lab policy that lists the operation, and
runs through the same pipeline: signed single-use approval, server-side
dry-run, environment revalidation, one apply, independent verification and
the chained audit. Nothing runs unless the policy allows the operation for
that target; automatic approval additionally requires the operation in the
target's `autoRemediate`.

| Operation | Target kinds | Bound | Verifier | Rollback (divergent apply, `--allow-rollback` only) |
|---|---|---|---|---|
| `scale-up` (policy name `scale`) | Deployment, StatefulSet | +1 replica from 1..9, within the target's `minReplicas`/`maxReplicas` | rollout fully available | previous `spec.replicas` |
| `restart` | Deployment, StatefulSet, DaemonSet | pod-template `restartedAt` annotation bound to the plan's creation time | rollout fully available | none (pods cannot be un-rolled) |
| `fix-probe` | Deployment, StatefulSet, DaemonSet | one container's liveness `failureThreshold` +2, up to 10 | rollout fully available | previous `failureThreshold` |
| `bump-memory-limit` | Deployment, StatefulSet, DaemonSet | one container's memory limit x1.5, up to 4Gi | rollout fully available | previous limit |
| `bump-cpu-request` | Deployment, StatefulSet, DaemonSet | one container's CPU request x1.5, up to 8 cores | rollout fully available | previous request |
| `bump-memory-request` | Deployment, StatefulSet, DaemonSet | one container's memory request x1.5, up to 4Gi and never above that container's memory limit | rollout fully available, then the live request equals the approved value and fits the limit | previous request |
| `raise-hpa-max` | HorizontalPodAutoscaler | `maxReplicas` + ceil(25%) (at least +1), up to 50, within the target's `minReplicas`/`maxReplicas` | the HPA controller has reconciled since the raise, can scale, and either wants fewer replicas than the new ceiling or reports every Resource utilization at or below target; then the scale target is fully available | previous `maxReplicas` |

Every verified execution must also pass the dependent-Service check (each
Service selecting the target's pods, for an HPA its scale target's pods, has
a ready endpoint) and the target's declared SLOs.

## Which finding proposes which operation

`k8g plan suggest [--file bundle.json]` runs the analyzers and lists the
operations that address current findings, as ready-to-review
`k8g plan ...` commands. It drafts nothing.

| Finding | Suggested operation |
|---|---|
| `pod.oom-killed` (regular container, owning workload observed) | `bump-memory-limit` when the template container has a memory limit; otherwise `bump-memory-request` when it has a memory request |
| `hpa.at-ceiling-above-target` | `raise-hpa-max` |
| `hpa.scaling-limited` at `maxReplicas` (not at `minReplicas`) | `raise-hpa-max` |

A container OOM-killed without a memory limit was killed by node memory
pressure, not its own cgroup limit; raising its request reserves memory for
it on the node and lowers its OOM-kill priority.

## bump-memory-request

```sh
k8g plan bump-memory-request deployment/api --container app --export plan.json
```

The baseline must show a positive memory request for the container. The
executor re-checks the live request and that a set limit still admits the
new value before patching.

## raise-hpa-max

```sh
k8g plan raise-hpa-max hpa/api --export plan.json
```

The baseline must show the HPA pinned at its ceiling (current and desired
replicas both at `maxReplicas`) with unmet demand: a Resource metric above
its utilization target, or `ScalingLimited=True` with reason
`TooManyReplicas`. The HPA must scale an `apps/v1` Deployment or StatefulSet
in the same namespace that is itself opted into the lab and passes the
template safety checks.

Policy target, where `min:max` bounds the HPA's new `maxReplicas`:

```sh
k8g lab-remediate init ... --target HorizontalPodAutoscaler/api-hpa:raise-hpa-max:2:20
```

The target's `templateDigest` pins the HPA spec without `maxReplicas`
(scale target, `minReplicas`, metrics, behavior), so a repeated raise needs
no new policy but any other spec change does. `init` tolerates HPAs named as
`raise-hpa-max` targets; any other HPA in the lab namespace still denies
non-scale operations. At execution the target must be the namespace's only
HPA; PDBs and LimitRanges must be readable but do not deny (no Pod is
replaced and no template changes); a ResourceQuota must have headroom for the
added Pods at the scale target's per-Pod requests.

The plan does not pin the HPA's `resourceVersion`: the controller rewrites
status every sync, so such a pin would expire while the plan awaits approval,
and HPAs have no `metadata.generation`. The signed patch instead tests the
UID, scale target, `minReplicas` and current `maxReplicas`, and the precheck
compares the rest of the spec with `templateDigest`.

Verification reads the HPA every 3 seconds for up to 40 samples (about two
minutes, the default `execute` deadline for this operation) and needs three
consecutive passing ones, so relief has time to show once the new replicas are
ready and reporting metrics. If the controller does not reconcile or demand
stays above target in that window, the result is `verification-failed` with
the raise still applied. The execution gateway uses its own
`--execution-timeout`; set it to `2m` for this operation.

RBAC on the lab cluster: the executor Role needs `patch` on
`autoscaling/horizontalpodautoscalers` restricted to the HPA's
`resourceNames`; the verifier already reads HPAs and the scale target. The
Helm chart grants the operator no write access to HPAs: all changes use the
separate executor credentials.

## Not provided

- `rollout-undo`: reverting a Deployment needs the previous ReplicaSet's full
  pod template in the signed patch. Evidence bundles do not carry templates
  (they can hold literal environment values), and the transport guard only
  sends patches whose exact bytes were approved.
- `bump-cpu-limit`: CPU limits are not collected and no analyzer reports CPU
  throttling.

## Audit trail

Every execution step and every `suspend`, `resume` and `revoke` is a
record in the policy's state directory, chained by SHA-256 to the
previous one. Each record carries `requestedBy` (who asked: the local
user and host from the CLI, the caller's identity from the gateway, the
`RemediationPlan` from the operator) and the approver key IDs that
signed.

After every append, `audit-head.json` is rewritten atomically (0600) with
the record count and the last record's hash. `lab-remediate verify-audit`
recomputes the chain and compares it with that anchor, so it reports a
record edited, reordered or removed anywhere, including from the end, and
a deleted anchor. Execution refuses to append to a log that no longer
matches its anchor; restore the state directory or start a new one with
`init`. A crash between a record and its anchor leaves the log one record
ahead, which is accepted and repaired by the next append.

What this does not prove: someone who can write every file in the state
directory can rewrite the records and the anchor together. Only an
external audit sink (`--audit-sink-url`, Helm `operator.auditSink`) keeps
a copy outside that reach. It is therefore required when remediation
reaches a non-loopback API server (`--allow-remote-endpoint`, the
operator's `remoteEndpoint`). To keep the log local anyway, declare it:
`--require-audit-sink=off`, `"remediation": {"requireAuditSink": "off"}`
in `--config`, `--remediation-require-audit-sink=off` or Helm
`operator.auditSink.required: "off"`. `"on"` requires a sink even for a
loopback lab. A flag and the config file that declare different values
are an error. The loopback lab needs no new step.

