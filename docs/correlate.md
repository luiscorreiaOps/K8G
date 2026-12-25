# Selecting and correlating resources (`k8g select`, `k8g correlate`)

An app has 500 Pods and 50 of them fail. `k8g select` picks exactly those
50 and tells you what they share. `k8g correlate` relates them to one
other resource, such as a Node, a ConfigMap, a database Deployment, a
Service or a NetworkPolicy, and says how many of them each relation holds
for. Both read one snapshot, either live (read-only) or from `--file`.
Neither changes anything.

These commands report relations and timing. They never report a cause:
"50 of 50 failing Pods read ConfigMap X, created 4 minutes before the
first failure" is a fact about the snapshot, not proof that the
ConfigMap broke them.

## The 50 of 500

```bash
# The failing Pods of checkout, and what they share
k8g select -n shop -l app=checkout --status failing

# How they differ from the other 450 Pods of the Deployment
k8g select -n shop --owner deployment/checkout --status failing --compare

# Relate them to the ConfigMap they read, then to the database
k8g correlate -n shop -l app=checkout --status failing --with configmap/checkout-config-h4k2
k8g correlate -n shop -l app=checkout --status failing --with deployment/db
```

```
 K8G  select  shop  50 members · read-only

 ── Members (50) ──────────────────────────────────────────
   KIND  NAMESPACE  NAME                NODE    STATUS                                      RESTARTS
   Pod   shop       checkout-7d9-00000  node-3  failing,not-ready,restarting,with-findings  3
   ...
   rows 1-50 of 50

 ── Summary ───────────────────────────────────────────────
   status      failing 50 · not-ready 50 · restarting 50 · with-findings 50
   nodes       node-3 50
   restarts    223 in all, 50 members restarted, most 6 (checkout-7d9-00003)
   version     ReplicaSet checkout-7d9 (revision 7): 50 members, app=img#ffe16824b9d2

 ── Compared with the rest (50 selected, 450 rest) ────────
   DIMENSION  VALUE                   SELECTED   REST
   node       node-3                  50 (100%)  0 (0%)      notable
   finding    warning pod.oom-killed  50 (100%)  0 (0%)      notable
```

```
 K8G  correlate  ConfigMap shop/checkout-config-h4k2  50 members · window 30m0s · relations and timing, not causes

 ── Relations (2) ─────────────────────────────────────────
   ● mounts-configmap  50 of 50 members · structural
     50 of 50 members read (volume, envFrom or env) ConfigMap shop/checkout-config-h4k2
   ● change-before-failure  50 of 50 failing members · timing
     ConfigMap shop/checkout-config-h4k2 created at 2026-12-07T12:06:00Z: 4 minutes
     before the first member failure after it; 50 of 50 failing members failed
     within 30 minutes after it (median 6 minutes)

 ── Checked ───────────────────────────────────────────────
 ── Not observable ────────────────────────────────────────
```

## Selecting

Every flag you give must hold for a member (AND):

| Flag | Selects |
|---|---|
| `-l`, `--selector` | a label selector: `app=web`, `tier in (a,b)`, `!canary`. Labels are collected hashed, so `gt` and `lt` are refused |
| `--owner` | resources owned, directly or through ReplicaSets, by `Kind/name` or `namespace/Kind/name` |
| `--node` | Pods on that Node |
| `--name` | words of the name, where space, `-`, `_`, `.` and `/` are the same and case does not matter: `--name "exemple pod"` finds `exemple-pod-7f9c` among a thousand Pods |
| `--status` | `failing`, `pending`, `not-ready`, `restarting`, `healthy`, `with-findings`; several with commas match any of them |
| `--kind` | kinds (default `Pod`; `*` for every kind except Event) |
| `--ref`, `--refs-file` | explicit members, one `Kind/name` or `namespace/Kind/name` per line (`#` comments). The file must be a regular file of at most 1 MiB. It is only parsed, never run, and a bad line is named by its number |
| `--limit` | most members kept (default 5,000, at most 20,000); the total is still counted |
| `-n`, `-A` | the namespaces (with `--file`, every namespace of the snapshot unless `-n` is given) |

A ref that is not in the snapshot is listed as unresolved and is not an
error. Nothing matching exits 3, and a bad flag exits 2.

The members table pages with `--rows` (default 50, `0` for all) and
`--page`. Columns stay aligned for any number of rows. `-o json` and
`-o yaml` list every member (see `schemas/selection.v1alpha1.json`).

## Summary and comparison

The summary counts the members by status, phase, Node, zone (zone label
values are hashed and shown as `zone#...`), finding rule and severity,
and Event reason. It also gives their restarts, ages, and versions (the
ReplicaSet and revision, or the controller revision, and the hashes of
the template images). It names concentrations, where 80% or more of at
least three failing, not-ready or restarting members share one Node,
zone or version. It also names outliers: restart counts far above the
rest, or a minority version.

`--compare` sets the selection against the rest of its owning workloads.
For members without an owner, the rest is the rest of their namespaces.
Each value is counted on both sides with its share. Differences of 20
points or more are marked notable. When `--limit` cut the selection, the
matching members it did not keep are on neither side: they are not in
the rest, the heading says how many were left out and `-o json` counts
them in `comparison.excluded`, with a note.

## Correlating

`--with` names the other resource. Without a namespace, it takes the
members' namespace. A name that exists in two namespaces is an error, not
a guess. `--window` (default 30m, from 1m to 24h) is how far before the
members' failures a change counts.

| Relation | Holds when |
|---|---|
| `same-node` | members run on the Node |
| `shares-node` | members run on a Node where the other resource's Pods run |
| `selected-by-service` | the Service selects the members (its ready endpoint count is shown) |
| `selected-by-network-policy` | the NetworkPolicy's podSelector selects them |
| `mounts-configmap`, `mounts-secret`, `mounts-pvc` | the Pod spec reads it by name (volume, projected volume, envFrom, env valueFrom) |
| `owned-by`, `same-owner`, `same-version`, `same-image` | ownership, the other Pod's owner or revision, or a template image hash in common |
| `network-reach-to`, `network-reach-from` | the NetworkPolicy verdict (allowed, denied, indeterminate) for traffic to the other resource's ports and back, as `k8g reach` computes it |
| `change-before-failure`, `change-after-failure` | a rollout, scale, Node condition, eviction or creation of the other resource, in the window before the members' failures or up to 5 minutes after them |
| `event-before-failure`, `event-after-failure` | an Event about it at that time |
| `failed-before`, `failed-after` | the other resource (or what it owns) failed first, or after |

Every relation carries how many members it holds for ("31 of 50
members"; timing relations count members with a dated failure), up to
ten sample members, and the evidence IDs behind it. When nothing relates,
the answer says so. Every correlation lists what was checked and what the
snapshot cannot show. For example, K8G collects no Secret or ConfigMap
data, so a Secret's change can never be dated, and a ConfigMap's change
can be dated only by its creation. Which Pods are in a Service's
endpoints is not collected either, so the selector match stands in for
it.

## Bounds and safety

The commands are read-only and take no cluster write permission. Every
cluster string is sanitized before output. Secrets appear only by the
names Pods reference. On a 10,000-Pod snapshot, select, summarize and
correlate take 200 to 300 ms together on a laptop, and a test keeps them
under a fixed ceiling.

The console's multi-select and the `selection/correlation` and
`workload/why-down` questions of [`k8g ask`](ai/ask.md) call the same
`internal/sre/correlate` API: `Select`, `Summarize`, `Compare`,
`Correlate`, `Related` and `CorrelateEach`.
