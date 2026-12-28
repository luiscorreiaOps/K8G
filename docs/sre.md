# SRE: cases, response times, SLOs, SLAs and right-sizing (`k8g cases`, `k8g slo`, `k8g sla`, `k8g rightsize`)

K8G detects incidents; `k8g cases` tracks the response to them. Each
incident saved with `--db` has a case: what K8G observed (detected,
recovered, reopened) and what people recorded (acknowledged, mitigated,
resolved, owner, notes), in one append-only, hash-chained log. From that log
K8G computes response times: MTTD, MTTA, MTTM, MTTR, time to observed
recovery and MTBF. `k8g rightsize` recommends requests, limits and
autoscaling from usage history (see [Right-sizing](#right-sizing-k8g-rightsize)).

Everything about cases here reads and writes the `--db` SQLite file only. No case
command touches the cluster, and nothing in a case ever triggers a
remediation or a notification.

On top of that, `k8g slo` measures declared service level objectives
(attainment, error budget, burn rates, alert states, forecast) from
Prometheus or from the cases, and `k8g sla` measures declared agreements
with a party per calendar month or quarter: availability over SLOs with
maintenance left out, response limits per severity, credits. See
[SLOs](#slos-k8g-slo) and [SLAs](#slas-k8g-sla) below.

## Where the code lives

`internal/sre` is the one place for SRE logic: the case status machine and
which action is allowed when, the event a detection sample produces, the
onset of an episode, episode folding, the metric definitions and their
statistics, the cleaning of human text, and the SLO and SLA declarations,
their validation and every formula below (`declare.go`, `slo.go`,
`sloincidents.go`, `sla.go`, `slaeval.go`, `interval.go`). The Prometheus
SLI reader is `internal/sre/promsli`. New SRE work (recurrence,
change-failure rate) goes there too.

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
- The figures above are response times, not SLOs. SLOs and SLAs come
  from declared objectives and time series (below), never from snapshots.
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
k8g cases metrics --db FILE [--since 30d] [--until T] [--namespace N[,N...]] [--cluster C]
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

## SLOs (`k8g slo`)

An SLO is declared, never inferred: an objective (a percent such as
`99.9`), a window and an SLI. K8G consumes Prometheus; it does not replace
it, store its series or write recording rules.

### Declarations

SLOs and SLAs are declared in a file named by `--sre-file`
(`apiVersion: k8g.sre/v1alpha1`, JSON or YAML) or in the `sre` section of
`--config` (the same fields without `apiVersion`). Each list (SLOs, SLAs)
lives in one of the two; declaring a list in both, or `prometheus`
differently in both, is an error: neither overrides the other. The file is
read with the config file's rules: owned by you or root, not group- or
world-writable, at most 4 MiB, one document. It holds at most 500 SLOs
and 500 SLAs; a file over either is refused whole, and the message says
which limit, by how many, and to remove them or split the file
(`k8g slo validate`, the console's SRE screen); adding one past the
limit from the CLI or the console is refused the same way. They are
evaluated four at a time, so a larger file takes longer, never more
queries at once. Every field is checked; unknown,
repeated or differently cased keys (`Window` next to `window`) are
errors.

```yaml
apiVersion: k8g.sre/v1alpha1
prometheus:
  url: https://prometheus.monitoring:9090
  headerFile: /etc/k8g/prometheus-headers   # absolute; "Authorization: Bearer ..."
  timeout: 20s                              # per request, 1s to 60s
slos:
  - name: checkout-availability
    service: checkout
    objective: 99.9
    window: 30d                             # 1d to 90d, or calendar-month (UTC)
    sli:
      ratio:
        good: sum(increase(http_requests_total{job="checkout",code!~"5.."}[$window]))
        total: sum(increase(http_requests_total{job="checkout"}[$window]))
        step: 5m                            # 1m, 5m, 10m, 15m, 30m or 1h
  - name: checkout-latency
    objective: 99
    window: 28d
    sli:
      latency:
        query: histogram_quantile(0.99, sum by (le) (rate(http_request_duration_seconds_bucket{job="checkout"}[$window])))
        threshold: 300ms
  - name: payments-up
    objective: 99.5
    window: calendar-month
    sli:
      incidents:
        namespace: payments
        resource: Deployment/api              # optional; also cluster
        minSeverity: warning                  # optional: critical, warning or info
        start: detected                       # or onset
        watchedSince: "2026-11-01T00:00:00Z"  # required: since when K8G watches
```

In `--config` (JSON):

```json
{"apiVersion": "k8g.io/v1alpha1",
 "sre": {"prometheus": {"url": "https://prometheus.monitoring:9090"},
         "slos": [{"name": "checkout-availability", "objective": 99.9, "window": "30d",
                   "sli": {"ratio": {"good": "sum(increase(ok[$window]))", "total": "sum(increase(all[$window]))"}}}]}}
```

Rules: names are lowercase DNS labels; an objective is from 50 to 99.999
(100 leaves no error budget and is refused); PromQL comes only from the
declarations, at most 2000 bytes, must use `$window` (replaced by the step,
such as `5m`), may use no other `$` variable and no control character; a
latency threshold is above 0 and at most 1h; `ratio` has `good` or `bad`,
never both. A Prometheus window may span at most 30000 steps (a 30d window
needs a step of 5m or more).

`--prometheus-url`, `--header-file` and `--header` must agree with what is
declared; a difference is an error. Credential headers go in a header
file (0600 or 0440), never on the command line, and are never logged. A
credential over plain http to a non-loopback host is refused unless
`--allow-plaintext-credentials` or `query.plaintextCredentials: on` says
the traffic is encrypted elsewhere (`=false` or `off` declares it off; the
two disagreeing is an error).

### SLIs and the data read

- **ratio**: one `query_range` per query over the window and the 72 hours
  of the longest burn window, on a grid aligned to the step. Step `i`
  covers `[start + i*step, start + (i+1)*step)` and is answered by the
  point at its end. Series are summed (at most 64). `bad` is turned into
  `good = total - bad`; `good > total` is clamped and counted. A `bad`
  query that returns no series at all in the read (a 5xx counter that
  Prometheus has not seen yet) means no bad events: each step whose
  `total` is answered counts with `bad = 0` and as covered, and
  `quality.badAbsentSteps` says how many steps were read that way. A
  missing `total` is always a gap, and a `good` query without series is
  never read as 0.
- **latency**: one series; a step is good when its value is at or under the
  threshold, bad above it or when `+Inf`, and has no traffic when `NaN`
  (no requests). The unit is seconds of good time.
- **incidents**: time, in seconds. Bad time is the union of the episodes of
  the matching cases (`start: detected` or the earlier `onset`, to the
  first of resolved and recovered, or now). Watched time runs from
  `watchedSince`; before it there is no data, not good time. Cases come
  from `--db` (all clusters in the file, at most 2000 per read; a
  truncated read is flagged).

A missing, `NaN` (ratio), infinite (ratio), negative or unparseable point
is a gap: no data, never good. Points off the grid and repeated points are
dropped and counted. Counter resets are the query's business: use
`increase()`/`rate()`, which handle them. Reads go in chunks under
Prometheus's 11000-point limit, with the declared timeout, and a response
over 16 MiB is refused.

### Formulas

With `b = 1 - objective/100` and, over the window, `good`, `total` and
`bad = total - good`:

```
window      = [end - W, end), end = now truncated to the step
              (calendar-month: from the 1st, 00:00 UTC)
attainment  = good / total                       (no data or no traffic: none)
allowed     = b * total
consumed    = bad
remaining   = allowed - consumed
consumed %  = 100 * (1 - attainment) / b
burn(w)     = (1 - good_w/total_w) / b over [end - w, end), for w in
              5m, 30m, 1h, 2h, 6h, 1d, 3d (only when the step divides w)
coverage    = seconds with data / seconds of the window (gaps listed, max 10)
```

A step partly inside an interval counts in proportion to its overlap.
Alerts are the multiwindow pairs, each firing when both burns are at or
above `share * period / long`:

| Alert | Severity | Long / short | Share of the budget |
|---|---|---|---|
| page-1h | page | 1h / 5m | 2% |
| page-6h | page | 6h / 30m | 5% |
| ticket-1d | ticket | 1d / 2h | 10% |
| ticket-3d | ticket | 3d / 6h | 10% |

`period` is the rolling window, or the whole calendar month. With a 30d
window the thresholds are 14.4, 6, 3 and 1. Alert states are computed and
shown; K8G sends them nowhere.

An alert whose long or short window the step does not divide is
`unevaluable`: it can never fire. A step of 10m, 15m or 30m leaves
page-1h (its 5m short window) unevaluable, and 1h leaves page-1h and
page-6h, so no page alert at all; 1m and 5m serve every alert. `slo
validate` lists these as warnings (`warnings` in its JSON), `status` and
`check` repeat them, and `check --fail-on page` (or `ticket`, `at-risk`)
stops with exit 2 before reading anything when an SLO's step leaves no
alert of that severity to evaluate, instead of passing forever.

Forecast, from the 1h burn `B`, assuming `B` and the window's average
traffic `r = total / seconds with data` go on: `exhausted` when remaining
is 0 or less; `none` when `B` is 0. The budget is a ratio (`allowed = b *
total`), so it is not a fixed pool that `B` drains:

- **calendar-month.** Nothing leaves the window and the allowance grows
  with the traffic. With `e` the seconds of the month with data so far
  (the elapsed time when there are no gaps), `c` the consumed fraction and
  `t` seconds from now, bad reaches allowed when
  `c*b*r*e + B*b*r*t = b*r*(e + t)`, so

  ```
  t = e * (1 - c) / (B - 1)          seconds, only when B > 1
  x = E * (1 - c) / (B - 1)          the same as a fraction of the month,
                                     E = e / period (x and E in one unit)
  ```

  `B <= 1` is `none` (the allowance grows at least as fast as the
  errors), and so is a `t` at or past the end of the month. Day 1 of 30
  at 50% consumed and `B = 2` runs out in half a day; day 20 at 94.9% and
  `B = 0.5` never does.
- **rolling.** The oldest steps leave as new ones enter. The window is
  replayed forward step by step (at most 4320 slices): the good and bad of
  the steps that leave are taken out, `r` per second enters with `B * b`
  of it bad, and the forecast is the first time bad reaches `b * total`,
  interpolated within the slice. Not within one window is `none`: after a
  window has gone by, consumption is `B`. Recent errors can therefore run
  a budget out at `B <= 1`, and old errors leaving can make it last longer
  than `remaining / B`.

A forecast past the window or month end, or too far to hold as a time,
is `none`, never a wrapped date. It is a projection of the last hour, not
a prediction.

State: `no-data` (no traffic or no data in the window) before `exhausted`
(remaining <= 0) before `at-risk` (an alert fires) before `ok`. A
calendar month that has just begun is `period-start`, not `no-data`: from
00:00 UTC on the 1st until the first step ends its window is empty, and
for its first hour a window with data but no traffic yet is too young to
measure. A young window with no data at all is still `no-data`.
`check --fail-on no-data` does not fire on `period-start`, so a cron run
at midnight on the 1st does not fail every month; burn rates and alerts
still read the hours before midnight.

### Commands

```
k8g slo list     [--sre-file F | --config C]
k8g slo validate [--sre-file F | --config C]
k8g slo status   [NAME...] [--prometheus-url U] [--header-file F] [--db FILE] [--at T]
k8g slo check    [NAME...] [--fail-on exhausted,page,ticket,at-risk,no-data,low-coverage] [--min-coverage 90]
```

`-o json|yaml` everywhere (`status` follows
`schemas/slo-report.v1alpha1.json`). `--db` must name an existing file:
a path that does not exist stops with exit 2, never an empty database
read as "no incidents" (the same holds for `k8g sla`). `check` exits 6 when an SLO meets a
`--fail-on` condition (default `exhausted,page`), 0 otherwise; a usage or
declaration error exits 2 and an unknown name 3. `--at` evaluates as of an
RFC 3339 time.

`k8g slo report` measures SLOs over any period, each objective applied to
the period whatever its declared window:

```
k8g slo report [NAME...] [--period 7d] [--timezone Z]
k8g slo report --for NAMESPACE/KIND/NAME [--period P] [--db FILE [--cluster C]]
```

`--period` is `Nh` (1 to 72), `Nd` (1 to 93), `today`, `month`,
`previous-month`, `YYYY-MM` or `FROM..TO` (dates, the last included, or
RFC 3339 times), at most 93 days, cut to now. With `--for` it reports the
SLOs about that resource (those whose `subject` is it, and incident SLIs
scoped to it) and, with `--db`, its incidents in the period: episodes,
open time, response metrics and the latest episodes. A step without data
is a gap and coverage says how much of the period had data.

One `--db` can record several clusters (each company's or environment's),
and the same namespace and name can exist in more than one. `--cluster`
keeps the incidents to one cluster, the `cluster` value of `k8g cases list
-o json`; when the file has no incident of that cluster, the report
says so with a warning (a cluster with none yet and a mistyped value
read the same), never as a plain "no incidents". The console passes the cluster it observes, and its incidents
templates scope the SLI to it. An incident SLI without `cluster` counts
the cases of every cluster in `--db`: declare `cluster` (`slo set
--incidents-cluster`) when one file records several. The cluster value
is a digest of the API endpoint and its CA, so a file recorded through
another endpoint holds another value; when `--db` has no incident of an
SLI's declared cluster at all, `slo status` says so
(`quality.unknownCluster`), since that reads as time without an incident.

An SLO may name the resource it is about, which `report --for` and the
console use; it changes nothing in how the SLO is measured:

```yaml
    subject: {namespace: shop, resource: Deployment/checkout}
```

### Changing declarations

```
k8g slo set NAME [--objective P] [--window W] [--service S] [--description D]
                 [--good Q | --bad Q] [--total Q] [--step S]
                 [--latency-query Q --threshold T]
                 [--incidents-namespace N] [--incidents-resource K/N] [--incidents-cluster C]
                 [--min-severity S] [--watched-since T]
                 [--for NAMESPACE/KIND/NAME [--sli availability|incidents]] [--subject REF|none]
                 [--rename NEW] [--from-file F|-] [--dry-run]
k8g slo remove NAME [--dry-run]
k8g slo show NAME [-o json]
k8g sla set NAME [--party P] [--service S] [--owner O] [--period month|quarter] [--timezone Z]
                 [--effective-from D] [--effective-until D]
                 [--availability SLO[,SLO]=TARGET]... [--fail-on S,...]
                 [--rename NEW] [--from-file F|-] [--dry-run]
k8g sla remove NAME [--dry-run]
k8g sla show NAME [-o json]
```

They change `--sre-file` only, on the machine they run on; the cluster is
never written and Prometheus and `--db` are only read. `set` adds the
declaration or changes the fields given; a new SLO needs `--objective`.
`--for` with `--sli availability` writes the kube-state-metrics queries of
a Deployment, StatefulSet, DaemonSet or Pod; `--sli incidents` counts the
time without an open incident of that resource. `--from-file` takes a
whole declaration as `show` prints it, with the same strict keys. A rename
of an SLO also renames it in the SLAs of the same file; an SLO an SLA
names is not removed.

Each change is checked with the whole file and the declarations of
`--config` before anything is written, as `validate` would check it; a
file that does not read is not changed. A YAML file keeps its comments,
its order and the style of the lines that did not change; a JSON file is
written indented. A list declared in `--config` is not changed (edit the
config file). Edits of one file run one at a time, across processes (the
console and a shell), each reading what the one before wrote. The file is
replaced atomically with mode 0600, never through a symlink, and not at
all when it changed during the edit. Every
change is first appended to `sre-audit.log` next to the file, with who
made it (user and host), the event (`slo-add`, `sla-update`,
`slo-remove`, ...), the fields changed and whether it came from the CLI or
the console; when that record cannot be written, the file is not changed.
A change made from what was read earlier (a console form, or `set` over
a declaration of the file) is refused when that declaration changed,
appeared or disappeared since: nothing is written, and the change is
made again from the file as it is. `--dry-run` prints the declaration and
the change, writing nothing.

## SLAs (`k8g sla`)

An SLA is a commitment to a party for a service, measured per calendar
month or quarter in a declared time zone.

```yaml
slas:
  - name: checkout-gold
    party: customer-a          # a label; sent to a hosted model only as party-1
    service: checkout
    owner: team-sre
    effectiveFrom: "2026-01-01" # optional, inclusive local dates
    effectiveUntil: "2027-12-31"
    period: month              # or quarter
    timezone: America/Sao_Paulo
    availability:
      - slos: [checkout-availability]
        target: 99.5           # must not be above the SLOs' objectives...
        # allowStricterThanSLO: true   # ...unless declared on purpose
        credits:               # text only; K8G handles no money
          - {below: 99.5, credit: 10}
          - {below: 99.0, credit: 25}
    maintenance:
      - name: weekly patching
        weekly: {days: [sun], start: "02:00", duration: 2h}
      - once: {from: "2026-12-26T22:00:00-03:00", until: "2026-12-27T02:00:00-03:00"}
    response:
      scope: {namespace: shop}  # cluster, namespace, resource
      clock: business-hours     # or 24x7, declared explicitly
      businessHours: {days: [mon, tue, wed, thu, fri], start: "09:00", end: "18:00"}
      severities: {critical: sev1, warning: sev2}   # incident severity -> SLA severity
      targets:
        sev1: {acknowledge: 15m, resolve: 4h}
        sev2: {acknowledge: 1h, mitigate: 8h}
      target: 95               # optional: percent of cases within the limits
    failOn: [breached]         # what makes 'sla check' exit 6 (default)
```

An SLA target stricter than one of its SLOs' objectives is refused: the
agreement would promise more than the team aims for. Declare
`allowStricterThanSLO: true` on the commitment to accept it on purpose.
A Prometheus SLO read by an SLA needs a step that keeps the period under
30000 steps (5m or more for a quarter).

### Calendar, time zone and DST

A month runs from the 1st at 00:00 to the next 1st at 00:00, local time
in `timezone` (an IANA name; `Local` is refused); a quarter from Jan, Apr,
Jul or Oct 1st. Periods are labelled `2026-11` or `2026-Q4`; `current` and
`previous` are taken in the SLA's time zone. A local time that does not
exist (spring forward) or exists twice (fall back) is read with the offset
in effect before the change (as Python's `fold=0`), so periods follow the
clock: New York's March 2026 lasts 31 days minus one hour, its November 30
days plus one. Effective dates are inclusive local dates.

### Availability

Maintenance windows (weekly in local time, or one-off with an offset; at
most 50) are unioned, cut to the period and left out: overlapping windows
count once, and a window that crosses the period's start or end counts
only inside. With `L` the countable (non-maintenance) seconds of the
effective period, `E` those elapsed until the evaluation, `a` the SLI's
attainment over them, `c` its coverage and `r` the error ratio of the last
hour:

```
downtime   = (1 - a) * c * E        equivalent minutes of full outage
unknown    = (1 - c) * E            time without data
allowed    = (1 - target/100) * L
remaining  = (allowed - downtime) / 60 minutes
worst %    = 100 * (1 - (downtime + unknown) / E)
best %     = 100 * (1 - downtime / E)
projected  = downtime + r * (L - E)
```

- **breached** when downtime > allowed (exactly at the allowance is met);
- **at risk** while the period runs and projected > allowed;
- **unknown** when there is no data, when downtime + unknown > allowed (the
  missing time could breach it), or while the period runs without
  last-hour data;
- **met** otherwise. Time without data is never counted as met.

The bad time inside maintenance is shown apart (`maintenanceBad`).

**Credits** are text: the tier with the lowest `below` that the lowest
attainment among the commitment's SLOs is strictly under (attainment
exactly at a tier is not under it). A credit is provisional while the
period runs, while coverage is under 100%, or when the state is unknown.

### Response times

Each episode detected in the effective period, in the scope, is judged by
its incident severity mapped to an SLA severity (unmapped: `not-covered`;
no severity recorded: `unknown`). Its timers start at detection and stop
at the first response (acknowledge, mitigate or resolve recorded with
`k8g cases`), at mitigated, and at resolved. Elapsed time runs only on the
clock:

- `24x7`: all time.
- `business-hours`: the declared days, `start` to `end` local time; an
  `end` at or before `start` ends the next day (`22:00`-`06:00` covers
  the night that starts on the declared day); `24:00` is midnight. A case
  detected on a weekend starts counting on the next business hour.

A timer stopped at or under its limit is **met** (exactly at the limit is
met), past it **breached** (stopped or still running), and running under
it **pending**; a stop before the start is **unknown**. With `--at`, a
response recorded after `--at` has not happened yet: detected 10:00,
acknowledged 10:30 with a 15m limit is pending at 10:10 (10 minutes
elapsed), breached from 10:15. The deadline is
where the clock reaches the limit. Maintenance does not pause timers. A
case that spans two periods counts in the period it was detected in. A
reopened case is judged per episode.

Compliance is `met / (met + breached)`. Without a target the response is
breached when any case is, unknown when any is unknown, met otherwise.
With a target, from `worst = met / all` and `best = (met + pending +
unknown) / all`: breached when the period is over and best < target, at
risk while it runs and best < target, met when worst >= target, otherwise
at risk or unknown. No case is met.

The SLA's state is the worst of its commitments: breached, at risk,
unknown, met; `not-in-effect` before its effective dates. Cases are listed
breached first, at most 200.

### Commands

```
k8g sla list     [--sre-file F | --config C]
k8g sla validate [--sre-file F | --config C]
k8g sla status   [NAME...] [--period current|previous|YYYY-MM|YYYY-Qn] [--db FILE] [--prometheus-url U] [--at T]
k8g sla report   [NAME...] [--period P] -o text|json|yaml|markdown
k8g sla check    [NAME...] [--period P] [--fail-on breached,at-risk,unknown]
```

`report -o json` and `status -o json` follow
`schemas/sla-report.v1alpha1.json`; `-o markdown` is a document to attach.
Each report run is logged with who ran it. `check` exits 6 when an SLA's
state is in its `failOn` (or `--fail-on`; when both are declared and
differ, the check stops with exit 2).

### Limits

- Figures are as good as the SLI: a ratio is what the query counts, an
  incident SLI is what K8G detected and people recorded.
- Watch integration, in-cluster evaluation and an SLO metrics endpoint
  are not in this version: `k8g slo` and `k8g sla` are CLI evaluations
  (cron or CI), and the Helm chart declares nothing for them.
- The SLO forecast assumes the last hour's burn and the window's average
  traffic go on; the SLA at-risk projection is a straight line from the
  last hour.

## Selecting and correlating resources

`internal/sre/correlate` selects a set of resources (for example the 50
failing Pods of a 500-Pod app), summarizes them, compares them with the
rest of their workload and relates them to one other resource by
structure and timing. The commands are `k8g select` and `k8g correlate`;
see [Selecting and correlating resources](correlate.md).

## Right-sizing (`k8g rightsize`)

`k8g rightsize` recommends CPU and memory requests, limits and autoscaling
for a workload's containers from what they used over a window, and ranks a
namespace's workloads by what they could release and by their risk. Each
value comes with the facts it rests on, the data coverage and a
confidence. It is a preview: nothing is applied, and nothing writes to the
cluster. `--patch` prints a strategic merge patch to review; K8G never
sends it.

```sh
k8g rightsize deployment/checkout -n shop --prometheus-endpoint https://prometheus.example --since 14d
k8g rightsize -n shop -l app=checkout --prometheus-endpoint https://prometheus.example --rank risk
k8g rightsize deployment/checkout -n shop --prometheus-endpoint https://prometheus.example --patch -o json
k8g rightsize -n shop          # snapshot only: current settings, OOM kills and restarts, no recommendation
```

A Deployment, StatefulSet or DaemonSet (`deploy`, `sts`, `ds`) is named
`kind/name`; without one, every workload of the namespace (`-n`, one
namespace) or those matching `-l` (`a=b`, `a!=b`, `a`, `!a`; no set-based
selectors) are ranked, at most 200. The objects come from the cluster
snapshot (or `--file`); usage comes from `--prometheus-endpoint` with
`--prometheus-header`/`--prometheus-header-file`, refused over plain http
for a non-loopback host unless `--allow-plaintext-credentials`. Every run
logs who ran it, the scope and the window. Exit codes: 0 done (also when
data is insufficient: the report says so), 1 Prometheus unreadable, 2 bad
flags, window or selector, 3 workload not found.

### Data

From the cluster, a live run lists only Deployments, ReplicaSets,
StatefulSets, DaemonSets, Pods and HorizontalPodAutoscalers in the scope:
`get` and `list` on those are all it needs. A `--file` snapshot is read as
it is.

From Prometheus (cAdvisor and kube-state-metrics names by default):

| Key | Default | Use |
|---|---|---|
| `cpuUsage` | `container_cpu_usage_seconds_total` | `rate(...[5m])` per pod and container |
| `memoryWorkingSet` | `container_memory_working_set_bytes` | `max_over_time(...[5m])` |
| `cpuThrottledPeriods`, `cpuPeriods` | `container_cpu_cfs_throttled_periods_total`, `container_cpu_cfs_periods_total` | throttling ratio |
| `restarts` | `kube_pod_container_status_restarts_total` | restarts, OOM kills |
| `lastTerminatedReason` | `kube_pod_container_status_last_terminated_reason` | `reason="OOMKilled"` |
| `requests`, `limits` | `kube_pod_container_resource_requests`, `..._limits` | current values when the snapshot lacks them (CPU limit) |
| `hpaInfo`, `hpaMinReplicas`, `hpaMaxReplicas`, `hpaTargetMetric` | `kube_horizontalpodautoscaler_*` | the HPA when the snapshot lacks it |

Pods are matched by the workload's pod-name pattern (`name-<hash>-<id>`,
`name-<ordinal>`, `name-<id>`) in the namespace. Names and labels are
declared in the config file and validated before any query; label values
are escaped, and nothing from the command line reaches PromQL unvalidated:

```yaml
rightsize:
  metrics: {memoryWorkingSet: container_memory_working_set_bytes}
  labels: {pod: pod, container: container, namespace: namespace}
  policy: {cpuPercentile: 95, memoryPercentile: 99, cpuHeadroom: 0.15}
```

Keys of the `rightsize` section, like those of `sre`, are case-sensitive:
`CPUPercentile` next to `cpuPercentile`, or a `Rightsize` section next to
`rightsize`, is an unknown field and the config is refused, so one
spelling cannot silently override the other.

Bounds: window 24h to 90d (`--since`, default 14d); step 5m, longer for
windows over about 34 days so a series stays under 10000 points; range
queries start with a 1-day piece and then grow to about 100000 points per
response (at most 10000 steps), sized by the series each step returned so
far, 4 at a time; a response over the size budget is read again in 1-day
pieces; at most 500 series and 32 containers
per workload; `--prometheus-timeout` (default 30s, at most 60s) per query
and `--history-timeout` (default 5m) per run; responses over 16 MiB are
refused. NaN, Inf, negative, implausible (over 4096 cores or 64 TiB) and
out-of-window samples are dropped and counted; duplicates keep the
highest value per step; counters that drop are treated as resets.

Without Prometheus the report lists current settings, OOM kills and
restarts from the snapshot and says the usage percentiles are missing; it
recommends nothing.

### Method

Per container, over all its pods' samples in the window:

- **Coverage**: points, distinct steps present over the steps between the
  first and last sample, gaps (3 or more missing steps), longest gap, pods.
  A resource with no data, under 24h of span or under 60% of steps present
  is `insufficient-data` and names what is missing.
- **Percentiles**: CPU p50, p90, p95, p99, max (cores); working set p50,
  p95, p99, max (bytes). Linear interpolation between ranks.
- **Spikes**: per hour of week (workday or weekend × hour, from at least 12
  samples, else the whole window), a sample is a spike when it is above
  median + 6 × max(1.4826 × MAD, 5% of the median, floor) with floors 5m
  cores and 4Mi. Spikes are excluded from the percentiles only when they
  are at most 2% of samples; otherwise they are kept and the confidence is
  at most medium. The max always includes them.
- **Throttling**: increase of throttled periods / increase of periods.
- **OOM kills**: restarts while `last_terminated_reason{reason="OOMKilled"}`
  is 1, at least one per pod where it is; the OOM point is the larger of
  the memory limit and the highest working set in the 10 minutes before.
- **Leak**: per pod, the working set split at drops of over 50%
  (restarts); a segment of at least 24h and 24 points leaks when its least
  squares slope is positive, R² ≥ 0.6, the growth is at least 25% of the
  start value and the last quarter still grows at half the slope. A leak is
  suspected when at least half the pods judged leak.

Recommendations (defaults; `policy` keys in parentheses):

| Setting | Formula |
|---|---|
| CPU request | p95 (`cpuPercentile`: 90, 95, 99) × 1.15 (`cpuHeadroom`) |
| CPU limit | none; alternative max(2 × request (`cpuLimitFactor`), max × 1.20 (`cpuLimitMargin`)) |
| Memory request | p99 (`memoryPercentile`: 95, 99) × 1.15 (`memoryHeadroom`) |
| Memory limit | max(max × 1.20 (`memoryLimitMargin`), request, OOM point × 1.25 (`oomMargin`)) |

CPU is rounded up to 5m below 100m, 10m below 1 core, 50m above (at least
10m); memory to 4Mi below 256Mi, 16Mi below 2Gi, 64Mi above (at least
16Mi). The CPU limit is "none" because a request already guarantees the
share and a limit only adds throttling; when the container has a limit
today, or a policy requires one, the generous value is given with the
throttling it saw. With a suspected leak, the memory request is sized from
the first 24h of each pod (p99 × headroom), never from the growth; the
limit is kept, or raised to the early max × 1.20 or the OOM point, and the
report says to fix the leak.

**Autoscaling.** Total CPU per step is profiled per hour of week. The
target utilization is 80%, 70% or 60% for per-pod p99/p50 under 1.5, under
2.5 or above. Replicas: min = ceil(hourly low (median) / (pod request ×
target)), at least 2 when the workload runs 2 or more today; max =
ceil(hourly peak (p95) × 1.20 (`hpaPeakMargin`) / (pod request × target)).
Without an HPA, a peak-to-trough ratio of 2 or more suggests one; with an
HPA, K8G says whether it fits or what to tune (time at max over 5%, a max
below the computed one, a different min or a target 10 points off), and how
well total CPU tracks the replica count (correlation ≥ 0.6). DaemonSets
are not autoscaled.

**Routine.** With at least 8 days, the hour-of-week routine of total CPU is
learned on the first three quarters and checked on the last quarter (the
learning gate of `docs/learning.md`). When it holds and its peak is at
least twice the other hours, K8G suggests scheduled scaling with the
replicas for each.

**Savings and risk.** Savings = (current − recommended request) × mean
observed replicas, in cores and GiB; negative means more is needed. Under
the recommendation the report gives the share of samples above each
value and an OOM and throttling risk (high, medium, low). The current risk
score adds OOM kills, throttling, requests below median CPU or p95 memory,
memory near its limit, a leak and other restarts; namespaces are ranked by
waste and by risk.

### Confidence

| Level | When |
|---|---|
| high | at least 7 days, 90% of steps |
| medium | at least 3 days, 75% of steps |
| low | less |

and lowered to medium for frequent spikes, throttling over 25% or OOM
kills, to low for a leak. Each value states its reason. Read a low value as
a starting point to observe, not a setting to apply.

### Limits

- CPU is averaged over each step, so bursts shorter than a step are
  smoothed; memory keeps each step's highest working set.
- Pods are attributed by name pattern: a DaemonSet `api-v2` (pods
  `api-v2-<id>`) also matches the pattern of a Deployment `api`, because
  `v2` looks like a ReplicaSet hash. Check the pod count in the coverage.
- The snapshot carries no CPU limit; it comes from kube-state-metrics.
- `0` in a policy key means the default, so a headroom of exactly 0 cannot
  be declared.
- Usage does not show demand that was refused (throttled or queued), so a
  throttled container's percentiles understate what it wants.

### JSON

`-o json` and `-o yaml` follow `schemas/rightsize.v1alpha1.json`
(`schemaVersion: k8g.io/v1alpha1`): per workload its replicas, HPA,
containers (current values, coverage, CPU and memory statistics, spikes,
hour-of-week profile, leak, OOM, recommendations with action `set`, `none`,
`keep` or `insufficient-data`, formula, facts, confidence and reason, risk
and savings), autoscaling, routine, savings, risk and the patch preview.
`applied` is always false. Lists are never null.

The logic is `sre.Rightsize(ctx, source, scope)` (`internal/sre/rightsize`):
a pure function of the workloads and their history, which a console or a
tool broker can call with any `rightsize.Source`.

## AI

AI questions about a case (for example a handoff summary for the next
on-call, or what slowed detection, acknowledgement or recovery) live in
`internal/sre/ask`. They read the case through `sre.LoadCase`: its folded
state, episodes, interleaved timeline and response times, the same data as
the JSON above. A model may draft a note or a summary for a person to read
and record; it never changes a case. Only a person's `k8g cases` command
records a state change, and `sre.Decide` is its only gate.

`k8g ask slo/burn NAME` asks why an SLO's budget is burning, and `k8g ask
sla/risk NAME --period P` why an SLA is at risk. Both evaluate the
declaration first (same flags as `slo status` and `sla status`) and send
only the figures: never the PromQL; an SLA's party is sent as `party-1`
and its owner as `person-1`. The SLA's and the SLOs' own names are sent as
`sla-1`, `slo-1`, `slo-2`, ... (a name such as `customer-a-gold` would name
the party), and `RestoreNames` in `internal/sre/ask` puts the declared
names back, as whole tokens, in the validated answer on this machine. A
read error is sent only as its class (`timeout`, `unreachable`,
`bad query` or `no data`), never its text: a Prometheus error can quote a
series' labels, customer names included.

`workload/rightsize` (`k8g ask workload/rightsize ns/deployment/name
--prometheus-endpoint ...`) explains a workload's rightsizing from the
computed report only: its recommendations, facts, coverage, confidence,
risk and autoscaling, at most 3 containers, the workload and its HPA
pseudonymized for a hosted model. It reads a 14d window. The model explains
values; it never chooses them.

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
