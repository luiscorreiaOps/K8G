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
(`internal/incidentstore`).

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

Weights are stored as named JSON tagged with the feature set. A model with
another feature set, an unknown feature or a weight beyond ±20 does not load.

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
`--actor`, then `K8G_ACTOR`, then `os:<user>`, at most 128 characters.

The newest note recorded with an `actionable` operator label comes back as
an unverified operator note wherever that incident reappears: the
`priorKnowledge` of a later investigation, similar past incidents (see
[rag](rag.md#operator-notes)) and the `search_runbooks` tool. A later
`noise` label by any operator hides it; implicit labels never carry one.

## Guards

Applied in order when labels become training examples:

1. Labels from another feature set or with an unreadable vector are skipped.
2. An incident with any operator label keeps only its operator labels.
3. The labels of one incident fingerprint are scaled to a total weight of at
   most 1, so a flapping incident or several people labeling it count once.
4. One operator's labels are scaled to at most max(50% of all operator
   weight, 100), so a single account cannot dominate training.

Training reads at most the newest 5000 labels. Learning rate, L2, weight
bound and epochs are validated against the bounds above.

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
   below the champion's. The floor matters when recent labels contradict
   older ones: the champion can then score as badly as the candidate, and
   "not worse" alone would promote a model that orders incidents worse than
   chance.

The champion may have been trained on labels that are now in the holdout,
which favors it; the gate errs toward keeping the current model.

Metrics (stored per version): ROC AUC (rank-sum, ties count one half),
NDCG@10 and precision@5 with binary relevance, log loss, Brier score and
ECE. Every holdout label counts once regardless of its weight.

Model statuses: `candidate` (passed, not promoted), `active`, `retired`
(replaced by a promotion) and `rejected` (failed the gates or rolled back).
The newest 50 versions are kept, plus the active one and the 10 most
recently promoted retired ones, so 10 successive rollbacks always find the
version they reactivate.

Ranking timestamps are stored as fixed-width RFC 3339 (nine fractional
digits, UTC). Label replay and rollback order by the parsed time, then the
row ID.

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
k8g ranking promote  --db k8g.db --version 4 [--force]
k8g ranking rollback --db k8g.db
k8g ranking explain  --db k8g.db --id <incident>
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
  rejected version without `--force`.

## Limits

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
