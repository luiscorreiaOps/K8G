# Learned incident ranking (`--ranking`)

Findings and incidents are ordered by severity, then ID. Inside one severity
that order says nothing about which item deserves attention first: a
one-off Pending Pod and a crash loop that has reopened five times on a
workload with a large blast radius look the same. `--ranking` adds an
advisory priority learned from anomaly signals, operational history and
operator feedback.

It is opt-in and bounded by these rules:

- Severity is never changed, nothing is hidden or dropped, and no score
  triggers remediation or notification.
- Without `--ranking`, output is unchanged.
- An untrained system behaves like the current one: the built-in prior
  reproduces severity order.
- Every score is reproducible and explained by named feature contributions.

The code is in `internal/ranking`; state lives in the `--db` SQLite file
(`internal/incidentstore`), and every change to it is recorded in a
hash-chained event log there (see [Integrity](#integrity)).

## Features

Each finding or incident becomes a fixed vector, feature set
`k8g.ranking.features/v1`. Values lie in [-1, 1] so weights are comparable.
Incident-level context (history, blast radius) is shared by the findings of
the incident; when a command has no incidents (`scan`, `investigate`) they
are grouped internally for context only.

| Feature | Value |
|---|---|
| `bias` | 1 |
| `severity.critical`, `severity.warning` | One-hot; `info` is the baseline |
| `confidence` | high 1, medium 0.5, low 0 (incident: highest of its findings) |
| `completeness.partial` | 1 when collection was partial |
| `family.workload`, `.network`, `.storage`, `.node`, `.policy`, `.anomaly` | One-hot from the analyzer ID prefix; unknown prefixes have none |
| `kind.pod`, `kind.controller`, `kind.node`, `kind.cluster-scoped` | Resource kind of the item (incident: ownership root) |
| `anomaly.z` | min(\|z\|, 10)/10 from the EWMA/MAD detector |
| `anomaly.trend-shift` | 1 when CUSUM detected sustained drift |
| `anomaly.forest-score` | mlforest score in [0, 1] |
| `recurrence.occurrences` | log1p(occurrences)/log1p(1000) |
| `recurrence.reopens` | log1p(reopens)/log1p(20); a reopen is a resolved incident observed again |
| `age.first-seen` | log1p(hours since first seen)/log1p(720) |
| `blast-radius.size` | log1p(related resources)/log1p(200), from `graph.CalculateBlastRadius` |
| `blast-radius.uncertain` | 1 when the traversal met unobserved nodes or incomplete coverage |
| `gitops-managed` | 1 when a GitOps/Helm ownership label is present |
| `remediation.history` | min(executed remediations, 10)/10 for the incident or its resource |
| `remediation.success-rate` | (verified + 1)/(executed + 2) - 0.5; 0 without history |
| `incident.findings` | log1p(findings in the incident)/log1p(50) |

Anomaly values reach the model through `Finding.anomalySignal`, which the
monitor computes for every anomaly finding but attaches only when ranking is
on. Executed remediations are those with status `verified`,
`verification-failed`, `rolled-back`, `apply-outcome-unknown`,
`slo-not-met` or `dependency-unhealthy`; denied attempts and dry runs are not
counted.

## Model

Logistic regression: `score = sigmoid(w · x)`, the probability that the item
is actionable.

- **Prior (version 0).** `bias -2`, `severity.critical 4`,
  `severity.warning 2`, every other weight 0. Scores are 0.88, 0.50 and
  0.12, identical within a severity, so ordering by score with input order
  as tie-break reproduces severity order.
- **Optimizer.** AdaGrad on weighted log loss with an L2 penalty centered on
  the prior, not on zero: with few labels the model stays close to severity
  order. Every weight is clipped to ±`WeightBound`.
- **Determinism.** Labels are replayed in chronological order (time, then
  ID) with no sampling or shuffling; the same labels always produce the same
  weights.
- **Defaults and bounds.**

  | Parameter | Default | Bound |
  |---|---|---|
  | Learning rate | 0.3 | [0.001, 0.5] |
  | L2 (toward prior) | 0.001 | [0, 1] |
  | Weight bound | 8 | [4, 20] |
  | Epochs | 10 | [1, 20] |

- **Calibration.** Log loss is a proper scoring rule, so scores are
  probabilities to the extent the model fits. Holdout log loss, Brier score
  and expected calibration error (10 bins) are stored with every model so
  miscalibration is visible; no separate calibrator is fitted.
- **Explanations.** Each `rank` lists the three largest terms `w_i · x_i` by
  absolute value. The bias is omitted because it is the same for every
  item. `k8g ranking explain` lists every non-zero term.

Weights are stored as named JSON tagged with the feature set. A model does
not load with another feature set, an unknown, missing or repeated feature,
a repeated or unknown key, trailing data, or a weight that is not finite or
lies beyond ±20. Label vectors reject repeated keys too.

## Labels

| Source | Label | Weight | Rule |
|---|---|---|---|
| `operator` | actionable or noise | 1.0 | `k8g incidents feedback` |
| `remediation-verified` | actionable | 0.5 | A remediation with status `verified` references the incident |
| `quick-auto-resolve` | noise | 0.2 | Resolved within 15 minutes of first being seen, at most 2 observations, no remediation and no other label |

Every label stores the feature vector at decision time, and retraining reads
only these stored vectors, never the current cluster, so it is
reproducible:

- An operator label takes the vector the incident was last scored with
  (kept in `ranking_feature_snapshots` by `incidents --db --ranking` and
  `watch --db --ranking`).
- An implicit label takes the vector the incident had before the event that
  produced it: the start of the earliest verified remediation, or the
  resolution. That is the newest snapshot scored strictly before the event,
  from the current snapshot or from `ranking_feature_history`, which keeps
  one snapshot per incident every 5 minutes, 48 per incident. Otherwise the
  remediation's own success would be a feature of its label:
  `remediation.history` and `remediation.success-rate` would count it and
  `age.first-seen` would be measured when the label was ingested.
- Without such a snapshot the vector is rebuilt from the stored incident
  (`featuresOrigin: reconstructed`; finding-level detail and blast radius
  are then zero). For an implicit label the rebuilt vector counts only
  remediations started before the event and measures age at the event;
  occurrences and reopens are counters without a timeline, so they are the
  values at ingestion.

An operator label replaces the same operator's earlier label for the
incident. Notes are whitespace-collapsed, stripped of control characters,
redacted for secret-shaped tokens and cut at 256 characters. The actor is
`--actor`, then `K8G_ACTOR`, then `os:<user>`, at most 128 characters of
ASCII letters, digits and `. _ @ : + - / =`, so a look-alike character
cannot imitate another actor. An actor is a claim, not an identity: the
event log records beside it the operating-system user that ran the
command.

The newest note recorded with an `actionable` operator label comes back as
an unverified operator note wherever that incident reappears: the
`priorKnowledge` of a later investigation, similar past incidents (see
[rag](rag.md#operator-notes)) and the `search_runbooks` tool. A later
`noise` label by any operator hides it; implicit labels never carry one.

## Guards

Applied in order when labels become training examples:

1. Labels the [event log](#integrity) has no event for, or whose stored
   content differs from what their event recorded, are left out (counted
   as `unrecorded` and `altered`).
2. Labels from another feature set, with an unreadable vector or one
   without its bias, or from an unknown source are skipped. A stored
   weight above its source's (table above) is lowered to it.
3. An incident with any operator label keeps only its operator labels.
4. The labels of one incident fingerprint are scaled to a total weight of at
   most 1, so a flapping incident or several people labeling it count once.
5. Operator actors whose first label falls within the burst window before
   the newest operator label are *new*. When older actors exist, the new
   actors together are scaled to at most the actor share of the older
   actors' weight, so a burst of made-up actor names cannot outvote the
   people who labeled before.
6. With two or more operator actors, each is scaled to at most the actor
   share of all operator weight, or 10, whichever is more, so a single
   account cannot dominate training.

Training reads at most the newest 5000 labels. Learning rate, L2, weight
bound and epochs are validated against the bounds above.

## Label provenance

`ranking train` lists the labels it used by source and by actor (the 20
with the most labels), with their weight after the guards and whether the
actor is new; `-o json` has the same in `guards`. Two more checks decide
whether a candidate that passed the quality gates is promoted:

- **Burst.** When more operator labels arrived within the burst window
  than before it, or at least 3 actors gave their first label within it,
  the candidate is stored as `candidate` and not promoted automatically,
  by `ranking train` or by the watch loop. A person reviews the labels and
  promotes it with `k8g ranking promote --version N`. One person labeling
  a first batch in one session is not a burst: there are no older labels
  and only one new actor.
- **Provenance gates.** `--min-actors` (operator labels must come from at
  least that many actors, when there are operator labels) and
  `--min-sources` (labels from at least that many of the three sources).
  A candidate below either is stored as `rejected`. Both default to 1,
  which asks nothing; a team that labels together can require 2.

| Setting | `ranking train` | `watch --ranking` | `--config` (`ranking.`) | Default | Off |
|---|---|---|---|---|---|
| Actor share (guards 5 and 6) | `--actor-share` | `--ranking-actor-share` | `actorShare` | 0.5 (0.1 to 0.9) | `off` |
| Burst window (guard 5, burst) | `--burst-window` | `--ranking-burst-window` | `burstWindow` | 24h (1h to 720h) | `off` |
| Fewest actors | `--min-actors` | `--ranking-min-actors` | `minActors` | 1 (1 to 20) | 1 |
| Fewest sources | `--min-sources` | `--ranking-min-sources` | `minSources` | 1 (1 to 3) | 1 |

A flag and the config file that declare different values stop the command
with an error; neither overrides the other. The Helm chart does not run
ranking (no Kubernetes object of the chart has a `--db`), so it has no
ranking values.

## Training and promotion

`k8g ranking train` and the watch loop run the same procedure:

1. Build examples with the guards.
2. With fewer than `--min-labels` (default 30) examples, stop; nothing is
   stored.
3. Split chronologically by incident: incidents are ordered by their first
   label and the newest 20% of them (at least 6, at most half) form the
   holdout. Every label of an incident goes to the side of its first label,
   so labels from several actors or sources on one incident (which share a
   vector) never land on both sides. The training split must contain both
   labels and the holdout at least 3 distinct incidents of each, otherwise
   no candidate is trained and nothing is stored.
4. Train the recipe on the training split and score the holdout; score the
   champion (the active model, or the prior) on the same holdout.
5. Train the candidate on all examples. This is the stored model.
6. Promote when the holdout AUC reaches `--min-auc` (default 0.6) and the
   holdout AUC and NDCG@10 are each no more than `--margin` (default 0.02)
   below the champion's, the [provenance gates](#label-provenance) pass and
   the labels are not a burst. The floor matters when recent labels contradict
   older ones: the champion can then score as badly as the candidate, and
   "not worse" alone would promote a model that orders incidents worse than
   chance.

The champion may have been trained on labels that are now in the holdout,
which favors it; the gate errs toward keeping the current model.

Metrics (stored per version): ROC AUC (rank-sum, ties count one half),
NDCG@10 and precision@5 with binary relevance, log loss, Brier score and
ECE. Every holdout label counts once regardless of its weight.

Model statuses: `candidate` (passed, not promoted, or held after a burst),
`active`, `retired` (replaced by a promotion) and `rejected` (failed the
gates or rolled back). A model row keeps the reason it was trained with;
promotions and rollbacks, with their reasons, go to the event log.
The newest 50 versions are kept, plus the active one and the 10 most
recently promoted retired ones, so 10 successive rollbacks always find the
version they reactivate. Rollback picks that version from the order of the
promotions in the event log, not from the editable `promoted_at` column.

Ranking timestamps are stored as fixed-width RFC 3339 (nine fractional
digits, UTC). Label replay and rollback order by the parsed time, then the
row ID.

## Integrity

Anyone who can write the `--db` file could otherwise edit the active
model's weights, add a second active model, insert labels or rewrite the
history of promotions. The ranking state is therefore tamper-evident:

- **Event log.** Table `ranking_events` is an append-only record of every
  change: `label`, `candidate` and `reject` (a trained version), `promote`,
  `force-promote`, `rollback`, `seal` and `recover`. Each event stores the
  actor, the operating-system user that ran the command, the time, the
  reason, the SHA-256 of the model row or label it refers to (feature set,
  weights, metrics, label count and creation time of a model; every column
  of a label) and the SHA-256 of the previous event. K8G never updates or
  deletes an event.
- **Genesis.** Upgrading a database from before the log records its
  existing models and labels as a `genesis` event, so they are verified
  from then on. A new database starts with an empty genesis.
- **Verification.** Every command that uses the ranking (`scan`,
  `investigate`, `incidents` and `watch` with `--ranking`, `mcp`,
  `mcp serve-http` and `a2a-serve` with `--ranking`, and every `ranking`
  command) replays the log from its last `genesis` or `recover` event and
  checks the hash of every event, the link to the previous one and the
  sequence numbers; that every stored model row matches the hash and the
  status the log gives it; and that exactly the version the log says is
  active is active. Labels with no event or a different content are left
  out of training. A removed event fails verification until a recovery;
  events missing before the last `genesis` or `recover` event are listed
  as history, since that event records the whole state.
- **Failure.** When the state does not verify, commands that score output
  log a warning and score with the built-in prior (severity order):
  ranking never breaks a scan. `ranking train`, `promote` and `rollback`
  refuse to change anything. `ranking status` lists what failed.
- **Recovery.** After finding out what changed the database,
  `k8g ranking recover --yes` records a `recover` event as the new baseline:
  every stored version becomes `rejected` (the prior is in effect until a
  new version is trained and promoted) and labels that match no event are
  deleted. With an event key, only events the key authenticates count: an
  event whose MAC verifies, or one linked by intact hashes to such an
  event (the events before a seal), so a label inserted together with a
  forged event is deleted. The earlier log stays and is shown as history.

`k8g ranking status` shows whether the state verifies, the number of
events, the head of the chain, whether an event key authenticated it, the
labels left out of training, and every event except labels: the full
promotion and rollback history with actor, user, time and reason.

### Event key (optional)

The chain detects editing a row or an event, not someone who rewrites the
whole log with recomputed hashes; anyone who can write the file can do
that. An operator who wants protection against it declares a key:

```sh
(umask 077; head -c 32 /dev/urandom | base64 > ~/.config/k8g/ranking.key)
k8g ranking seal --db k8g.db --ranking-event-key ~/.config/k8g/ranking.key
```

or `"ranking": {"eventKey": "/etc/k8g/ranking.key"}` in the
`--config` file. With a key, every event carries an HMAC-SHA256 of its
hash; `seal` adds the first one to an existing log, whose MAC covers every
event before it (a database used with the key from the start needs no
seal). From then on every event must carry a valid MAC, and a command run
without the key cannot add one, so it cannot break the chain either. The
only event a key accepts without a MAC is the empty `genesis` that starts
a new log; an empty `recover` event without one does not verify. The
key file must be a regular file of at least 32 characters, readable only
by you (chmod 600), and not the database or one of its companion files;
keep it where a process that can write the database cannot read it.

The key is off unless declared. `--ranking-event-key off` declares it off
explicitly; a flag and a config file that declare different keys stop the
command (the same file under two spellings of its path is not a
conflict). Without a key, MACs in a sealed log are not checked: commands
that score output (`incidents`, `watch`, `mcp` with `--ranking`, and
`ranking explain`) log a warning saying so, and `status` reports it.
Declaring `--ranking-event-key off` (or `"eventKey": "off"`) accepts that
explicitly and silences the warning.

## Continuous training in `watch`

`watch --db FILE --ranking` does, after each sample:

1. Persist the sample's incidents (before rendering, so occurrences and
   reopens are current).
2. Record new implicit labels (at most 200 per kind per sample; the
   15-minute quick-resolve window is part of the query, so incidents that
   took longer to resolve never use up the batch).
3. Apply one AdaGrad step per label recorded since the previous sample to a
   working model that starts from the active model. The working model never
   scores output; its prequential log loss (each label scored before it is
   learned) is logged as a drift indicator.
4. After `--ranking-retrain-every` new labels (default 20), train and gate a
   candidate, promote it if it passes, and restart the working model from
   the active one. Orphaned feature snapshots and snapshot history are
   pruned at the same time.
5. Score the sample with the active model (read from the database every
   sample, so a promotion or rollback from another process applies at the
   next sample) and store the incidents' feature snapshots.

A ranking failure is logged as a rate-limited warning and leaves the sample
unranked; it never stops the watch.

Each `watch` run is bounded by `--timeout` (at most 10 minutes) and
`--samples` (at most 60). For continuous training, run it repeatedly, for
example from a cron job or a shell loop; the model, labels and snapshots
persist in the `--db` file between runs.

## Operating it

```sh
# Score and order (default scope: within severity)
k8g incidents --db k8g.db --ranking
k8g watch --db k8g.db --ranking --samples 9 --interval 1m --timeout 10m
k8g investigate deployment/api --db k8g.db --ranking
k8g scan --db k8g.db --ranking --ranking-scope global

# Feedback
k8g incidents feedback --db k8g.db --id <incident> --label noise --note "expected during batch window"

# Model lifecycle
k8g ranking status   --db k8g.db
k8g ranking train    --db k8g.db [--min-labels 30] [--margin 0.02] [--min-auc 0.6] [--no-promote]
                     [--actor-share 0.5|off] [--burst-window 24h|off] [--min-actors 1] [--min-sources 1]
k8g ranking promote  --db k8g.db --version 4 [--force] [--reason "..."]
k8g ranking rollback --db k8g.db [--reason "..."]
k8g ranking explain  --db k8g.db --id <incident>

# Integrity
k8g ranking seal     --db k8g.db --ranking-event-key ~/.config/k8g/ranking.key
k8g ranking recover  --db k8g.db --yes [--reason "..."]
```

- `--ranking-scope within-severity` (default) orders by severity, then
  score. `global` orders by score alone, so an info finding can precede a
  warning; severity values are still unchanged. `investigate` always hands
  the planner a severity-first list, so its primary finding is never a lower
  severity than another finding; a global order is applied to the output
  afterwards.
- `scan` and `investigate` only read the database for ranking and store no
  snapshots; `incidents --db` and `watch --db` store them.
- Output gains a `rank` object on findings and incidents and an
  `anomalySignal` object on anomaly findings (both optional in the report
  and watch schemas). The table output adds a `PRIORITY` column, and Slack
  and Teams incident messages add the priority, only when ranking is on.
- `k8g mcp`, `mcp serve-http` and `a2a-serve` accept `--ranking` and
  `--ranking-scope` with `--incidents-db`: the `incidents` tool then returns
  the same `rank` objects (score, model version, top three contributions).
  The tool only reads the model and history; no snapshot is stored, and no
  tool records feedback, trains, promotes or rolls back a model. Without
  `--ranking` its output is unchanged.
- `rollback` rejects the active version and reactivates the most recently
  promoted retired one, or the prior when there is none. `promote` refuses a
  rejected version without `--force`; a forced promotion is recorded as
  `force-promote`.

## Limits

- Without an event key, someone who can write the `--db` file can rewrite
  the whole event log consistently and forge any history; the chain only
  catches edits that do not recompute it. With a key, they cannot add or
  change events, but replacing the file with an older copy of itself, or
  deleting ranking rows, is not prevented: it can only take ranking back to
  an earlier verified state or to the prior.
- Actor names are claims. The guards bound how much a burst of new names
  can weigh and hold its promotion, but a patient insider labeling slowly
  under one name, or a single new actor on a database with no labels yet,
  looks like a normal user. Within the caps, labels still reorder
  incidents inside a severity.
- Incident rows are observations that change with every sample and are not
  covered by the log; a label keeps the vector recorded at labeling time,
  so editing an incident afterwards does not change training.

- Labels are sparse and biased toward what operators look at. Until enough
  of both classes exist, the prior is in effect; the gate never promotes on
  fewer than `--min-labels` labels.
- Implicit labels are weak proxies: a verified remediation can fix a
  symptom that was not the priority, and an incident can resolve quickly
  and still have mattered. Their weights are low and operator labels
  override them.
- The holdout is small with few labels, so promotion decisions are noisy;
  the margin and the champion's advantage make the gate conservative rather
  than precise.
- Ranking does not model dependencies between incidents; blast radius is
  the only topology feature.
- Scores are comparable only within one model version.
- An operator label records the vector of the latest scoring, not of the
  first notification. Implicit labels use the snapshot history, which is
  thinned to one snapshot every 5 minutes and 48 per incident: an implicit
  label ingested long after its event can fall back to a rebuilt vector.
