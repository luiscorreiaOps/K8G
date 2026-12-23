# ADR 0003: Learning lives in a learned pack, served by a gRPC plugin

Accepted and implemented: `k8g learn`, `--learned-pack` and the plugin
`k8g learn serve` (see docs/learning.md). Signing packs is still open.

## Context

K8G learns about each cluster: local rules for problems that keep coming
back, and hourly routines such as a company that scales up and restarts its
workloads every workday at 07:00. Its incidents database (`--db`) holds the
history this learning comes from, but the database is working memory: `db
trim`, `watch --db-max-bytes` and `db reset` delete history by design, and a
new laptop or a new pod starts without it. Learning kept there would be lost
with it, could not be reviewed, and could not be shared by the K8G instances
that watch the same cluster.

The learning must also leave room for AI models without weakening ADR 0001:
the core stays read-only and deterministic, and nothing a model writes may
act on a cluster or change a built-in finding.

## Decision

1. **The learned pack is the source of truth.** `k8g learn` distills history
   (the database, a Prometheus-compatible history, saved bundles) into a
   directory of versioned files:
   - `manifest.json`: `k8g.io/learned-pack/v1alpha1`, the cluster identity,
     creation and expiry times, the K8G version and the SHA-256 of every
     other file;
   - `rules.json`: local rules (`k8g.io/local-rules/v1alpha1`);
   - `routines.json`: hourly routines (`k8g.io/routines/v1alpha1`);
   - `provenance.json`: the sources and time windows used, every gate
     result (rule replay, routine holdout) and, for anything a model
     drafted, the provider, model and prompt template version.

   Each build and each change by a person (pause, resume, delete, edit,
   rollback) writes a new generation directory (`gen-000001`, ...), never
   editing one in place; the newest generation that verifies is used, and
   provenance records who changed what and when. Writes are atomic
   (temporary directory, sync, rename), so a full disk or a crash never
   leaves a partial generation. A pack can be committed to the team's
   repository, or shipped as a ConfigMap or an OCI artifact. Deleting the
   database never deletes what was learned.

2. **Gates decide, not the learner.** Nothing enters a pack unless it passes
   its deterministic gate: a rule must fire on saved bundles of its problem
   and on no healthy bundle (`k8g rules check`); a routine is learned from the
   most recent weeks and must hold on held-out windows across the whole
   history read (walk-forward): on the newest window, on at least half of
   them, and without being exceeded on more than a quarter of its hours. A file edited by hand is
   validated the same way when it is read, and routine flags are recomputed
   from their counts.

3. **A gRPC plugin serves the pack.** `k8g learn serve` speaks the
   external analyzer protocol (`k8g.analyzer.v1alpha1`): K8G instances call
   it with `--external-analyzer learned=unix:///...` and get its findings
   through the existing validation (known objects only, sanitized text,
   severity cap, advisory, never sent to models, never selecting runbooks or
   remediation). Routines are offered through the `routines` capability and the
   additive `Routines` call, so an instance asks which of its findings came
   at a routine hour; the `learned-pack` capability lets `--learned off` skip
   the plugin. One
   plugin serves several instances and reloads a new pack without restarting
   them. `--learned-pack <dir>` reads the same pack in process, for a
   laptop.

4. **AI drafts, gates and people approve.** In `k8g learn`, a configured
   model may draft a rule and its explanation from a mined incident, and name
   a routine in the team's words ("workday ramp-up: first logins"). It
   receives only aggregated statistics or minimized evidence, its output is
   sanitized and marked as model-written, and it passes the same gates as any
   other entry. The plugin and the core never call a model. With no model
   configured, learning works the same way, deterministically.

## Consequences

- Learning survives database deletion, can be reviewed in a pull request,
  rolled back with the repository, and shared across instances and clusters.
- A pack can go stale: it expires (rules after at most 180 days, routines
  after 45), and an expired entry is skipped and reported.
- The plugin is one more process to run in a fleet; the in-process reader
  keeps the single-binary laptop use.
- The analyzer protocol gains its first capability (routines), additive
  within `v1alpha1`.
- Learning can always be turned off to check whether it caused a change:
  `--learned off` or `K8G_LEARNED=off` gives exactly plain K8G, and
  `--learned-disable` or `k8g learn pause` leaves one entry out.
- A learned entry adds context or an advisory finding; it never hides a
  finding, lowers a severity or selects a runbook.

## Open points

- Whether packs are signed by default or only when promoted.
- Whether `watch` writes a new pack candidate on a schedule or only on
  request.
