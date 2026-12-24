# Learning

A K8G that has watched a cluster for a year should know that cluster better
than a fresh install. Learning is how: K8G reads the cluster's own history,
keeps what repeats and holds up, and stores it in a **learned pack**, a
directory that outlives the incidents database (`--db` can be trimmed or
reset without losing what was learned). See
[ADR 0003](adr/0003-learned-pack.md) for the design.

```bash
k8g learn build --dir ~/k8g-learned/prod \
  --prometheus-endpoint https://mimir.example/prometheus --prometheus-header 'X-Scope-OrgID: prod' \
  --timezone America/Sao_Paulo --days 90 --holdout-days 7 \
  --series 'restarts=sum(increase(kube_pod_container_status_restarts_total[1h]))' \
  --series 'running-pods=max_over_time(sum(kube_pod_status_phase{phase="Running"})[1h:5m])' \
  --explains restarts=behavior.restart

k8g scan -A --learned-pack ~/k8g-learned/prod
k8g watch -A --learned-pack ~/k8g-learned/prod --learned-pack ~/k8g-learned/payments
```

## What is learned

| Entry | Learned from | Used for |
|---|---|---|
| `routine:<series>` | hourly history per workday and weekend hour, in the company's time zone | a finding of a rule the series `--explains`, seen at an hour when the routine repeats, is marked `learned.context: routine-hour` with what usually happens then |
| `local.<name>` | a local rule that passed the replay gate (`k8g learn edit --rules`) | an advisory finding, as with `--local-rules` |

A routine is an hour that is active on most days of the learning window
(at least 5 days, 60% of them; an hour with no value counts as quiet): for example restarts every workday at 07:00 when the company's first
logins arrive, or Pods scaling up at the start of the day.

## Serving a pack to several instances

`k8g learn serve` serves one or more packs over gRPC as an external
analyzer, so every K8G instance watching a cluster uses the same learning
without a copy of the pack:

```bash
k8g learn serve --dir /packs/prod --dir /packs/payments --listen unix:///run/k8g/learned.sock
k8g watch -A --external-analyzer learned=unix:///run/k8g/learned.sock
```

Rules come back as `ext.learned.local.<name>` findings and routines as the
same `learned` context, both checked by K8G like any external analyzer's
answer. The plugin looks for a new generation every `--reload` (30s) and
keeps serving the previous one when a new one fails to read. It listens only
on a Unix socket (created 0660, in a directory group and others cannot
write, created 0750 when missing) or a loopback address, reads packs and
nothing else, and never calls a model or the cluster. `--learned off` and
`K8G_LEARNED=off` skip it. A second `learn serve` on an address a running
one holds fails instead of taking it over: a socket is locked through a
`.lock` file next to it while it is served, and a socket left by a
process that ended is replaced. K8G takes routine context only from the analyzer
named `learned`; when the plugin runs as another user, declare its UID with
`--external-analyzer-uid learned=UID` and K8G checks the socket and, on
Linux, the serving process against it on every connection.

In a cluster, the Helm chart's `learned` values run the plugin as a
sidecar of the scan Job and, optionally, a CronJob that rebuilds the pack
from Prometheus (see the chart's README, "Learned packs").

## Gates decide, not the model

`learn build` learns each routine from the most recent `--learn-days`
(default 28), so learning follows the company when its routine changes.
The rest of `--days` becomes held-out windows of `--holdout-days`: for each,
a routine is learned from the weeks before it and judged on it
(walk-forward). A series is kept only if its routine held on the newest
window (at most 25% of routine hours missed), held on at least half of the
windows, and was exceeded on at most 25% of its held-out routine hours.
Every decision is written to the pack's provenance with its numbers, and
`--dry-run --until <time>` backtests learning at an earlier date.

A model can name what was learned (`--model-provider gemini --model ...`).
It sees only the computed statistics, never resource names, Secrets or logs;
its text is stored as an unverified note, cleaned of control characters,
links and command lines, and never changes what passes the gates.

## Learning never hides anything

A learned entry adds context or an advisory finding. It never removes a
finding, lowers a severity, selects a runbook or reaches a model prompt.

## Turning it off

| To | Use |
|---|---|
| run plain K8G and compare | `--learned off` or `K8G_LEARNED=off` |
| leave one entry out of one run | `--learned-disable routine:restarts` |
| pause an entry for everyone | `k8g learn pause --dir D routine:restarts` (`resume` undoes it) |
| remove an entry | `k8g learn delete --dir D local.payments-config` |
| go back | `k8g learn rollback --dir D --to 3` |

Every report that used a pack logs its generation and how many findings it
marked, and the report's limitations say so.

`k8g doctor --learned-pack D` reads each pack the way a scan does and reports
its generation, age, signature and limits; it warns when a newer generation
was skipped, the pack was not rebuilt for 30 days, a limit is near or its
rules are pinned to another cluster.

## Generations, limits and who changed what

Each build, pause, resume, delete, edit and rollback writes a new generation
(`gen-000001`, `gen-000002`, ...). Nothing is edited in place. The newest
generation that verifies is used; a damaged one is skipped with a warning.
`--keep` (default 5, at least 2) bounds the generations on disk.

Writers of one pack take turns: each holds a lock (`.lock` in the pack
directory) from reading the generation it derives from until the new one is
in place, so concurrent `build`, `pause`, `edit` or `rollback` commands never
drop each other's change. A writer that finds the pack busy logs that it is
waiting and waits up to 2 minutes (Ctrl-C stops it), then exits 1. Readers
never wait, and a command that cannot start a pack does not create a missing
directory.

| Limit | Value | When reached |
|---|---|---|
| series per pack | 32 (`--max-series`) | the least useful series on the held-out windows are left out (see below) |
| rules per pack | 200 | refused |
| notes | 256, 512 bytes each | notes of removed entries go first, then model notes; people's notes are kept |
| pack size | 4 MiB | refused |
| change history | newest 1024 changes | oldest dropped |

`k8g learn show` prints how full each limit is (`ok`, `near` from 90%,
`full`), and every write logs a warning for a limit that is near, so whoever
runs K8G sees it before entries are dropped. Everything dropped is listed
under `Reorganized` in the pack's provenance.

Past `--max-series`, the series that explained the most held-out hours
stay. With a model connected, the model may order the near-ties at the cut:
series within 25% of the usefulness of the last one kept. It sees only
their numbers and the findings they explain, so it can prefer two series
that explain different findings over two that explain the same ones. It can
never keep a series below that band or drop one above it, anything it
answers that is not a candidate is ignored, and when it does not answer the
ranking decides. `--model-reorganize=false` turns this off.

`k8g learn show --dir D` lists who changed the pack, when and how (OS
account and host), and every change is also logged.

## Disk full

A generation is written to a temporary directory, synced, and renamed into
place only when complete. Before writing, K8G checks free space plus an
8 MiB margin. On a full disk, a quota or a file size limit, the error log
says so with the free and needed bytes and what to do. Nothing partial is
left, and the previous generation stays in use.

## Signing

A pack can be signed so that only generations from a known key are used:

```bash
k8g learn keygen --out ~/.config/k8g-keys/learn.key      # learn.key (0600) and learn.key.pub
k8g learn build --dir D --sign-key ~/.config/k8g-keys/learn.key ...
k8g scan --learned-pack D --learned-trust ~/.config/k8g-keys/learn.key.pub
```

The signature (`manifest.sig`, Ed25519) covers `manifest.json`, which pins
every other file. With trusted keys, an unsigned, foreign or changed newer
generation is skipped with a warning and the newest trusted one is used.

Each place declares its own choice, and `off` is a declaration too:

| Where | Writes (`build`, `edit`, `pause`, ...) | Reads (`scan`, `watch`, `learn serve/show/list`, and writers too) |
|---|---|---|
| flags | `--sign-key FILE` or `--sign-key off` | `--learned-trust FILE` (`--trust` on `learn`) or `off` |
| `--config` file | `"learned": {"signing": "on", "signKey": "/abs/key"}` or `"signing": "off"` | `"verify": "required", "trustedKeys": ["/abs/key.pub"]` or `"verify": "off"` |
| Helm | `learned.signing.mode: on` with `existingSecret`, or `off` | `learned.verify.mode: required` with `publicKeys`, or `off` |

- A laptop's config file and a cluster's Helm values are separate: neither
  inherits from or overrides the other.
- A flag and the config file may repeat the same declaration; when they
  differ, the command stops instead of picking one.
- A pack whose current generation is signed is never written unsigned
  unless `off` is declared, and a writer refuses to derive from a generation
  whose signature by its own key no longer verifies.
- Writers read like readers: with trusted keys or a signing key, they
  derive from the newest generation that verifies with one of them, so an
  unsigned or foreign generation written after it is skipped with a
  warning and never signed into the next one. A directory signed only by
  keys not trusted here is refused; a pack never signed before is signed
  from its newest generation. `rollback --to N` refuses a generation that
  does not verify with these keys.
- Pruning old generations keeps the newest one that verifies with each of
  these keys, however many newer unsigned ones follow.
- Key files must be owned by you or root. The private key must be
  owner-private or read-only to its group (a mounted Secret, 0440); a
  public key must not be writable by group or others. `k8g learn list`
  shows each generation's signature and key.

## Security

The pack is trusted configuration. Its directory and files must be owned by
you or root and not writable by group or others; symlinks are refused. The
manifest pins every file by SHA-256, so a file changed after it was written
is refused, and with signing a changed manifest is refused too. Routine
flags are recomputed from their counts on load, so a flag cannot be set by
hand, but the counts themselves are only as trustworthy as the pack: protect
it with file permissions and, where several people or machines write it,
signing.
