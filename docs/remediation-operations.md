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
| `bump-cpu-limit` | Deployment, StatefulSet, DaemonSet | one container's CPU limit x1.5, up to 8 cores | rollout fully available | previous limit |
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

## A workload down because of OOM kills

Every operation needs a fully available baseline, except one case: a
`bump-memory-limit` for a workload that is down only because its
container is OOM-killed. A single replica in a restart loop is never
available, and the memory bump is the fix, so waiting for availability
would mean never fixing it.

`lab-remediate auto-run` and the operator's RemediationPlan both record
the workload's Pod selector in the plan (`podSelector`, covered by the
plan ID and the signed approval), read from the live workload through the
verifier; a workload that selects with `matchExpressions` gets none and
keeps the plain rule. The verifier lists exactly those Pods, and only the
workload's own count: a Pod whose controller is not the StatefulSet or
DaemonSet (by UID), or not the Deployment's ReplicaSet
(`<deployment>-<pod-template-hash>`), is ignored, even with the same
labels. The baseline passes only if all of these hold:

- the workload controller has observed the current spec and every replica
  runs the current template (`updatedReplicas` equals `spec.replicas`);
- the live selector has no `matchExpressions` and still equals the plan's,
  so a changed workload needs a new plan;
- the Pods fit in one list page;
- every Pod that is not Ready is down because the plan's container was
  OOM-killed: terminated by it now, waiting to restart after it, or running
  again less than 10 minutes after it; at least one Pod is;
- the Ready Pods and those down by OOM add up to `spec.replicas`, so no
  replica is missing for another reason (a quota, a node, an image pull).

A Pod that is down for any other reason, one that stays unready long after
an old OOM, a missing replica, a second container OOM-killed, or any other
operation keeps the plain rule: the baseline must be fully available.
Detection treats replicas of one container as one target, since the bump
patches that container in the Pod template once; two different containers
OOM-killed are still refused as ambiguous. After the apply the verifier
still requires the rollout to become fully available, and rolls back on
divergence when `--allow-rollback` is set.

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
`resourceNames` (the [cluster guard](#cluster-guard) that `init` writes
grants exactly that); the verifier already reads HPAs and the scale target. The
Helm chart grants the operator no write access to HPAs: all changes use the
separate executor credentials.

## Cluster guard

The lab policy, the approver key and the executor credential usually sit
on the same machine, so whoever controls that machine can run `init` again
with wider operations, sign with the new key, or skip K8G and patch a
target with the executor token. None of that is stopped by a local check.
The boundary is in the API server: `lab-remediate init` writes
`cluster-guard.yaml` (0600) next to `policy.json`, or to
`--cluster-guard-out`, derived from the targets it was given:

- a `Role` named `executor` that can only `patch` each target, by
  `resourceNames`, and its `RoleBinding`;
- a `ValidatingAdmissionPolicy` (`admissionregistration.k8s.io/v1`) and
  binding, matched on the executor's username, that refuse every write by
  the executor except an update of a target that changes only what one of
  that target's operations changes;
- a `ClusterRole` and binding that let the verifier read that policy and
  binding (nothing else).

A cluster administrator applies it once, instead of writing the executor
Role by hand:

```sh
kubectl apply -f ./lab/cluster-guard.yaml
```

What each operation may change, everything else on the object (other spec
fields, labels, annotations, other containers, other container fields)
staying equal:

| Operation | Allowed change |
|---|---|
| `scale` | `spec.replicas`, to a value within the target's `minReplicas`/`maxReplicas` |
| `restart` | the pod template's `kubectl.kubernetes.io/restartedAt` annotation (added or changed, not removed) |
| `fix-probe` | one or more containers' `livenessProbe.failureThreshold`, to 1..10 |
| `bump-memory-limit` | containers' `resources.limits.memory`, to a positive value up to 4Gi |
| `bump-cpu-request` | containers' `resources.requests.cpu`, to a positive value up to 8 |
| `bump-cpu-limit` | containers' `resources.limits.cpu`, to a positive value up to 8 |
| `bump-memory-request` | containers' `resources.requests.memory`, to a positive value up to 4Gi |
| `raise-hpa-max` | the HPA's `spec.maxReplicas`, to a value within the target's `minReplicas`/`maxReplicas` |

A field cannot be added or removed by these operations, and container
names and order cannot change. Deletes, creates, subresources (`scale`,
`status`) and any object that is not a target are refused. Rollbacks
(`--allow-rollback`) write the previous value and pass the same rule, so a
rollback to a value outside the declared bounds is refused by the guard.
Every rule is covered by `scripts/cluster-guard-e2e.py` against a real API
server.

With the guard applied, a widened policy fails at the server-side dry-run
(`server dry-run refused by the cluster guard (...)`, exit 4, nothing
changed), and a direct `PATCH` with the executor token is refused even if
someone gave the executor wider RBAC. Changing what the cluster allows
needs someone who can write admission policies and RBAC.

Before acting, `execute`, `preflight`, `auto-run`, the gateway and the
operator also check, through the verifier, that the guard in the cluster
is the one this policy needs: the policy and binding exist, carry the
policy's digest (`k8g.io/cluster-guard-digest`) and enforce exactly the
generated rules. Otherwise they stop at stage `cluster-guard` with exit 4
and the fix in the message. The check runs before the approval's nonce is
consumed and, in the automatic paths, before the attempt counts against
the cooldown and budget, so once the guard is applied the same approval
(or the next automatic run) works. This check is required when remediation
reaches a non-loopback API server (`--allow-remote-endpoint`, the
operator's `remoteEndpoint`) and can be declared: `--require-cluster-guard`
`on` or `off`, `"remediation": {"requireClusterGuard": "off"}` in
`--config`, `--remediation-require-cluster-guard` or Helm
`operator.clusterGuard.required`. A flag and the config file that declare
different values are an error. The loopback kind lab keeps working
without it, but `init` writes the guard there too.

The check is defense in depth and a clear error message: someone who
controls the machine can turn it off. The enforcement is the admission
policy and the Role in the cluster, which hold whatever runs on that
machine. For a policy created before this, write its guard with
`k8g lab-remediate cluster-guard --policy ./lab/policy.json --out
cluster-guard.yaml`. If its state directory also predates the audit head
anchor (no `audit-head.json`), adopt one too (see [Audit trail](#audit-trail)):
without it every execution is refused. A new `init` (for example to add a target) writes a
new guard, which the administrator applies again; until then, `execute`
refuses (when the check is on) and the API server refuses what the old
guard does not allow.

The admission policy needs Kubernetes 1.30 or later (`admissionregistration.k8s.io/v1`).

## Not provided

- `rollout-undo`: reverting a Deployment needs the previous ReplicaSet's full
  pod template in the signed patch. Evidence bundles do not carry templates
  (they can hold literal environment values), and the transport guard only
  sends patches whose exact bytes were approved.

## Per-identity scope

A policy may narrow what each authenticated gateway identity is allowed to
do, with `identityScopes`:

```json
"identityScopes": [
  {"identity": "ci", "targets": [{"kind": "Deployment", "name": "checkout"}], "operations": ["scale"]},
  {"identity": "oncall"}
]
```

When the list is present it is an allowlist: an identity with no entry may
not execute at all, one with an entry may act only on the targets it names
(all allowlisted targets when it names none) and request only the
operations it names (all the target already allows when it names none).

It can only narrow. A scope that named a target the policy does not
allowlist, or an operation that target does not allow, is rejected when the
policy is validated, so reading `targets` still tells you the whole blast
radius. A policy without `identityScopes` lets the gateway's own token,
and any identity on `/execute` (which carries a signed approval), request
any allowlisted target. `/auto-execute` signs the approval itself, so a
ServiceAccount or OIDC identity, which only proves it may read Pods in the
namespace, is refused there unless the policy declares `identityScopes`.

The check runs in the execution gateway before it connects to the cluster
or opens state, and before automatic approval records an attempt, so a
refused identity spends no cooldown or budget. It is a narrowing check on
top of every other policy check, never a replacement for one.

## Audit trail

Every execution step and every `suspend`, `resume`, `revoke` and
`adopt-audit-head` is a record in the policy's state directory, chained by SHA-256 to the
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
ahead, which is accepted and repaired by the next append; the record the
anchor names is still compared, so replacing it and adding one more is
refused. `verify-audit` and the doctor's `audit-chain` check hold the
chain lock while they list the records and read the anchor, so they can
run while executions append. They write nothing else: on a state
directory they cannot write (a read-only copy or backup), they take the
lock through an existing lock file opened read-only, and when there is
none they verify without it and say "verified without the chain lock:
<reason>". Appends always require the lock. The chain lock
(`audit-chain.lock` in the state directory, never removed) is an
operating-system file lock on Linux and macOS, retried every 20ms: a
waiter gets it soon after the holder is done, waits out a slow audit sink
(up to 45s), and leaves nothing open when it gives up; the lock of a
process that died is released by the system, so it is never left behind.

State directories created before the anchor existed have no
`audit-head.json`, and every append and `verify-audit` refuse them as if
it had been deleted. `k8g lab-remediate adopt-audit-head --policy
./lab/policy.json` verifies the whole chain, writes the anchor over the
current end and appends an `adopt-audit-head` record with who ran it; it
refuses when the chain is broken or an anchor already exists. It cannot
tell an old directory from one whose anchor was deleted with the last
records, so compare with a backup or the external audit sink first.

When the external audit sink refuses a record, the record is already in
the local log. `resume` then keeps the identity suspended and writes a
`resume-aborted` record after it, with the same `requestedBy`; restore
the sink and run `resume` again. `suspend` and `revoke` take effect and
report that their record was written locally but not shipped.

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

