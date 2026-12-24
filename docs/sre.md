# SRE: incident cases and response times (`k8g cases`)

K8G detects incidents; `k8g cases` tracks the response to them. Each
incident saved with `--db` has a case: what K8G observed (detected,
recovered, reopened) and what people recorded (acknowledged, mitigated,
resolved, owner, notes), in one append-only, hash-chained log. From that log
K8G computes response times: MTTD, MTTA, MTTM, MTTR, time to observed
recovery and MTBF.

Everything here reads and writes the `--db` SQLite file only. No case
command touches the cluster, and nothing in a case ever triggers a
remediation or a notification.

## Where the code lives

`internal/sre` is the one place for SRE logic: the case status machine and
which action is allowed when, the event a detection sample produces, the
onset of an episode, episode folding, the metric definitions and their
statistics, and the cleaning of human text. New SRE work (SLOs, error
budgets and burn rates, recurrence, change-failure rate) goes there too.

The other layers stay thin. `internal/incidentstore` persists and reads the
rows (`incident_case_events`) and `Upsert` writes the observed events in the
same transaction as the lifecycle change; `internal/cli` parses flags and
renders. The console and AI questions call the same `internal/sre` API
(`sre.LoadCase`, `sre.Fold`, `sre.Decide`, `sre.Compute`).

## Concepts

**Case.** One per incident ID. Its status:

```
open -> acknowledged -> mitigated -> resolved
  \__________________________/        |
     (mitigate from open too)         |
resolved --(reopen, or K8G sees it again)--> open
```

| Command | Allowed from | Records |
|---|---|---|
| `ack` | open | `acknowledged` |
| `mitigate` | open, acknowledged | `mitigated` |
| `resolve --note` | open, acknowledged, mitigated | `resolved`; refused while K8G still observes the incident open, unless `--still-observed` (recorded with the event) |
| `reopen` | resolved | `reopened` (by a person) |
| `assign --owner` | any | `assigned` |
| `note --text` | any | `noted` |

A refusal names the current status and what is allowed now (exit code 4).
`--status` values are read without regard to case.

**Observed events.** `k8g incidents --db`, `k8g watch --db` and the webhook
receivers call `Upsert`, which records:

- `detected` when an incident is new;
- `reopened` when a resolved incident is seen again (the case goes back to
  open);
- `recovered` when a complete sample no longer sees an open incident. The
  case status does not change: recovery is observed, resolution is
  declared by a person.

An incident that stays open writes nothing, so a long `watch` adds rows only
on transitions.

**Episode.** From one `detected` or `reopened` (observed or by a person) to
the next. Each episode has its own response times. Events of an incident
stored before case tracking existed fold into an episode marked
`untracked`, with no detection time; it is left out of every metric and
counted as missing.

**Who.** Every event has an `actor` (`k8g` for observed events; for a
person `--actor`, else `K8G_ACTOR`, else the operating-system user) and a
`recordedBy`, the identity of the process that wrote the row, which no flag
sets: `os:<user>` on a workstation (`os:uid=<n>` when the user has no
name), `k8s:pod/<namespace>/<pod>` in a cluster (see [In a
cluster](#in-a-cluster)). Both are attribution, not proof.

## Metric definitions

Per episode, then aggregated over the episodes detected in the window
(`--since`, default 30 days; `--until`; `--namespace`; `--cluster`). Each
metric reports `n`, mean, median (the mean of the two middle values for an
even count) and p90 (nearest rank: the ceil(0.9 n)-th smallest value). An
episode missing a timestamp, or whose result would be negative (clocks of
two machines disagreeing), is left out of that metric and counted as
`missing`.

| Metric | Definition |
|---|---|
| MTTD | detected - onset. Onset is the earliest evidence timestamp of the episode in the incident's stored timeline: each observation's event time, else the time it was observed. Evidence after detection, and for a reopened episode evidence at or before the previous end, is not the episode's. Labelled "from earliest evidence". |
| MTTA | first human response (acknowledged, mitigated or resolved) - detected |
| MTTM | first mitigated - detected |
| MTTR | resolved (declared by a person) - detected |
| TTR-observed | recovered (K8G no longer observes it) - detected |
| MTBF | next episode's detected - previous episode's end (the first of resolved and recovered), over every pair of consecutive episodes of the same incident whose later episode is in the window |

## Limits

- K8G sees only what it collects. An incident it did not observe is not in
  the figures, and one it observed late has a late detection time.
- Onset is the earliest evidence K8G stored, not the true start of the
  problem: Kubernetes events expire (one hour by default) and a resource
  that failed silently leaves none.
- Human times are what people recorded. An acknowledgement nobody recorded
  is missing, not zero.
- SLOs, error budgets and burn rates are not computed here. They need
  declared objectives and time series (Prometheus), and come in a later
  phase from that data and declared configuration, never from snapshots.
  The `--slo` checks of `lab-remediate` are post-change verification gates,
  not SLO tracking.

## Commands

```
k8g cases list    --db FILE [--status S] [--owner O] [--namespace N] [--cluster C] [--limit N]
k8g cases show    --db FILE --id ID
k8g cases ack     --db FILE --id ID [--note TEXT] [--actor A]
k8g cases mitigate --db FILE --id ID [--note TEXT] [--actor A]
k8g cases resolve --db FILE --id ID --note SUMMARY [--still-observed] [--actor A]
k8g cases reopen  --db FILE --id ID [--note TEXT] [--actor A]
k8g cases assign  --db FILE --id ID --owner O [--actor A]
k8g cases note    --db FILE --id ID --text TEXT [--actor A]
k8g cases metrics --db FILE [--since 30d] [--until T] [--namespace N] [--cluster C]
k8g cases verify  --db FILE
```

Every command takes `-o json` or `-o yaml`. Every write prints one line:
what changed, from which status to which, who did it and who recorded it.
`k8g incidents report` adds the case timeline and a "Case response" section
with each episode's response times once a person has recorded something on
the case.

## Integrity and safety

- The log is append-only: SQL triggers abort any `UPDATE` or `DELETE` on
  `incident_case_events`. Retention (`db trim`, the size budget, pruning)
  never removes case events; `k8g db reset` is the one explicit exception.
  The log is small (one row per transition or human action) but it is not
  shortened to fit a `watch --db-max-bytes` budget, so it is not counted in
  that budget either: the budget bounds the other history, and the file can
  grow past it by the size of the case log. Counting it would delete
  incidents, notifications and investigations to free almost nothing. When
  the case log alone is larger than `--db-max-bytes`, `watch` trims nothing
  else and warns once, naming the case log; raise the budget.
- Every row's SHA-256 covers its fields and the previous row's hash, in one
  global order. `k8g cases verify` reports the first broken row. The chain
  has no key: it detects rows edited, removed or reordered inside the log,
  and accidents, but someone who can rewrite the whole file can drop the
  triggers and recompute every hash, and a removed tail looks like a shorter
  log. Keep the file private (K8G creates it 0600).
- Before a human action appends, K8G checks that the triggers on the log
  are exactly the ones it creates (same names and bodies, and no other: an
  added trigger could drop or change appended rows), that every row of that
  case matches its hash and that the last two rows of the log match and
  link; if not, the action is refused (exit code 1) and says to run
  `k8g cases verify`, which names the trigger that differs and exits 1.
  Every append must store exactly one row, or the write fails instead of
  reporting success. Detection keeps recording what it observes on a
  damaged log, and `verify` keeps reporting the damage.
- `k8g db import` refuses a database whose triggers differ from the ones K8G
  creates, not only by name.
- Concurrent writers are safe: each change reads the case and appends in one
  immediate SQLite transaction, so two people acknowledging at once get one
  `acknowledged` and one refusal, and several `watch` processes and people
  on one `--db` keep one valid chain.
- Human text is cleaned when written and again when read: whitespace
  collapsed to one line, control and format characters (ANSI escapes,
  bidirectional overrides, NUL) removed before secret-shaped text is
  redacted, and length capped (notes 1000 characters, names 128). Actors and
  owners must be ASCII letters, digits and `. _ @ : + - / =`; `k8g`,
  `k8g:*` and `system:*` are reserved, and secret-shaped names are refused.
  Incident IDs are checked (1 to 128 of `A-Z a-z 0-9 . _ : -`) before any
  query. All SQL is parameterized and every read is bounded (5,000 events
  per case, 2,000 cases per list or metrics run).

## The JSON of a case (`k8g cases show -o json`)

Schema `k8g.case/v1alpha1`; fields are only added within a version.

```json
{
  "schemaVersion": "k8g.case/v1alpha1",
  "incidentID": "4f2a...",
  "status": "acknowledged",
  "owner": "team:payments",
  "cluster": "...", "namespace": "shop", "resource": "Deployment/checkout",
  "observed": {"lifecycle": "open", "firstSeen": "...", "lastSeen": "...", "resolvedAt": "..."},
  "episodes": [{
    "number": 1, "startedBy": "detected", "startedAt": "...",
    "detectedAt": "...", "onset": "...", "acknowledgedAt": "...", "mitigatedAt": "...",
    "resolvedAt": "...", "recoveredAt": "...", "firstResponseAt": "...", "endedAt": "...",
    "status": "acknowledged", "resolvedWhileObserved": false,
    "responseTimes": {"detectSeconds": 360, "acknowledgeSeconds": 240, "mitigateSeconds": 600,
                      "resolveSeconds": 2400, "recoverSeconds": 1200}
  }],
  "timeline": [{
    "seq": 1, "incidentID": "4f2a...", "at": "...", "kind": "detected", "origin": "observed",
    "actor": "k8g", "recordedBy": "k8s:pod/k8g/watch-0", "onset": "...",
    "cluster": "...", "namespace": "shop", "resource": "Deployment/checkout"
  }]
}
```

`startedBy` is `detected`, `reopened` (K8G saw it again),
`reopened-by-person` or `untracked`. `origin` is `observed` or `human`. A
missing timestamp or response time is left out. `cases metrics -o json` is
schema `k8g.sre-metrics/v1alpha1` with each metric's `n`, `missing`,
`meanSeconds`, `medianSeconds`, `p90Seconds`, definition and the limits.

## AI

AI questions about a case (for example a handoff summary for the next
on-call, or what slowed detection, acknowledgement or recovery) live in
`internal/sre/ask`. They read the case through `sre.LoadCase`: its folded
state, episodes, interleaved timeline and response times, the same data as
the JSON above. A model may draft a note or a summary for a person to read
and record; it never changes a case. Only a person's `k8g cases` command
records a state change, and `sre.Decide` is its only gate.

## In a cluster

The Helm chart does not keep a `--db` file: its scan, API, metrics and A2A
modes and the operator write no case events, and this feature adds no RBAC
permission and no write to the cluster. A `k8g watch --db` you run in a Pod
with the file on a volume records the observed events with
`recordedBy: k8s:pod/<namespace>/<pod>`, detected from
`KUBERNETES_SERVICE_HOST` and the service account namespace file (no token is
read, no API call is made). The Pod name is the hostname, or
`K8G_POD_NAME`; `K8G_POD_SERVICE_ACCOUNT` adds ` sa=<name>`. Both can come
from the downward API:

```yaml
env:
  - name: K8G_POD_NAME
    valueFrom: {fieldRef: {fieldPath: metadata.name}}
  - name: K8G_POD_SERVICE_ACCOUNT
    valueFrom: {fieldRef: {fieldPath: spec.serviceAccountName}}
```

Human case commands are CLI commands on a copy or a mount of that file;
case status is not exposed in the cluster (operator `Incident` status,
metrics) in this version.
