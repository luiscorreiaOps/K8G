# Console

`k8g console` (alias `k8g ui`) opens a read-only interactive view of one
snapshot. It uses the same collection and analysis as `scan` and the same
deterministic investigation as `investigate` (no model, no external probe).

```bash
k8g console                              # every namespace of the current context
k8g console -n shop                      # one namespace
k8g console -n shop,payments --context prod --allow-exec-auth
k8g console --file bundle.json           # an exported snapshot, offline
k8g console --plain                      # numbered text pages
k8g console --model-endpoint http://127.0.0.1:11434 --model qwen2.5:7b   # with AI answers
k8g console --db ~/k8g/incidents.db      # incident history; :cases, :incidents list
k8g console --sre-file sre.yaml --language pt-BR   # :slo status; answers in Portuguese
```

On a cluster it opens on every namespace unless `-n` or `--config` declares
a scope; `:ns` changes it while it runs.

The overview names the cluster as your kubeconfig does (the context, and
the cluster entry when it differs; an EKS ARN is cut to the cluster name)
and its Kubernetes version, then the cluster ID. The ID is what K8G goes
by; the names are display only, and a saved snapshot shows the ID alone.

## Screens

| Key | Screen | Shows | Enter / click |
|---|---|---|---|
| `o` | Overview | source, scope, coverage, findings by severity, top incidents | investigate the incident |
| `f` | Findings | every finding, most severe first | finding detail |
| `i` | Incidents | findings grouped by owning workload | investigate the workload |
| `m` | Map | ownership tree of a workload (ReplicaSets, Pods, volumes, Nodes) and what selects, scales or routes to it | focus that resource; on the root, list its findings |
| `c` | Coverage | each resource list with status, objects and reason, plus collection notes | |
| `s` | SRE | SLOs and SLAs of `--sre-file`, over each SLO's window or a period chosen | the SLO or SLA |
| `p` (or `,`) | Preferences | the console's own settings: its AI model and how it draws | change the setting |
| `h` `?` | Help | keys, commands and the safety statement | |

[Console screen map](console-screens.md) shows how screens and pages
connect, generated from the console and checked by a test.

The finding detail shows the observation, the next step, the rule's entry
from the built-in knowledge pack and the evidence references, with
`[1] Investigate` and `[2] Map`. The investigation shows the runbook steps,
the hypotheses ranked by evidence (confirmed, supporting, contradicted), the
candidates without evidence yet, recent changes and the findings in scope.

![Investigation page: runbook steps, a confirmed hypothesis, recent changes and findings in scope](images/console-investigation.svg)

![Map: ownership tree of a Pod down to its Node, with linked resources](images/console-map.svg)

## Input

Every action works four ways:

- **Mouse:** click a tab or a `[n]` button; click a row to select it and
  click it again to open it; the wheel scrolls.
- **Numbers:** type a row's number to open it. With ten or more rows, a
  first digit waits for a second one or Enter.
- **Keyboard:** arrows or `j`/`k`, PgUp/PgDn (a whole page, the next one
  starting right after the last row shown), Home/End, Enter, Esc or
  Backspace to go back, Tab and Shift+Tab or left/right between screens.
  In a sub-page Esc goes back one step; on a top-level screen other than
  Overview, three Esc in a row go to Overview. On Overview, holding Esc for five
  seconds asks whether to leave the console: `y` or Enter leaves, `n` stays.
- **Commands:** `:` opens a command line; as you type, up to seven
  [suggestions](#command-line) appear above the footer.
- **Search:** `/` filters the list on screen as you type, or searches every
  resource where there is no list ([Search](#search)).
- **Marking:** Space marks the resource of the selected row; Shift+click
  marks a range ([Selection](#selection)).
- **Sorting:** Findings, Incidents, Coverage and the SRE screen sort by
  a column (on SRE: name, state worst first, objective, attained,
  budget, burn, window; the SLAs follow name and state; its default is
  the file's order, and a row still loading or without data stays last).
  Shift+right picks the next column, Shift+left the previous one (`>` and
  `<` do the same; past the last comes K8G's default order: severity, then
  resource);
  Shift+up and Shift+down set ascending or descending; a click on a column
  heading sorts by it and a second click flips it. The sorted heading
  carries ▲ or ▼, and the line above the table says the current order and
  these keys. Each screen keeps its own order, and rows that compare
  equal keep the default order among themselves. A list is laid out once
  per collection: sorting and filtering only reorder or pick the finished
  rows, so a list of 100,000 findings re-sorts in about a tenth of a
  second.
- **Where you are:** the tab of the screen stays highlighted while pages
  are open over it, and a `path` line under the tabs names the way there,
  for example `path  Incidents › Investigation: Deployment shop/checkout`;
  Esc goes back along it. A long path keeps its screen and its last step.
- **Quitting:** `q` asks first (`y` or Enter leaves, `n` stays), as does
  holding Esc on Overview; Ctrl+C and `:quit` leave at once.

Every screen says things the same way: a list starts with its count in
bold and how it is ordered, a caveat is a muted `NOTE` behind a gray bar, and the keys it takes
are on their own `keys` line. A page that answers an action starts with a
badge naming it (`FINDING`, `INVESTIGATION`, `MAP`, `EXPLAIN`); its parts
open with a colored bar, and what K8G concluded (an observation, a
hypothesis) is in plain text, not gray.

Collections and investigations run in the background. The header names
each running job with a spinner and how long it has run, and a finished
job leaves a short notice there (`✓ collected in 0.4s`) that disappears
after a few seconds; every job shows as running for at least 0.7s, so a
fast one is still seen to run. One collection runs at a time (a second one,
or `:ns` during one, is refused by name); up to three investigations run
beside it and open their result when they finish; one that finishes after
a new collection says so instead of opening over newer data. Messages in
the footer start with a badge: `ERROR` in red, `WARNING` in yellow, `INFO`
in cyan; they leave after a few seconds (an error after eight) or at the
next key. The command line (`:`) and the filter (`/`) show a blinking
cursor.

To copy text, press `t` for text mode: the console hands the mouse to the
terminal, so a drag selects text and the terminal's own copy works; the
header and the footer show `TEXT MODE`, the footer says how to leave it, and every key still works. Press `t` again or Esc to give
the mouse back to the console; the screen is redrawn then, which clears a
selection left on it. Most terminals also select with Shift+drag
(Option+drag on macOS) without leaving mouse mode.

| Command | Does |
|---|---|
| `:investigate <target>` (`:inv`) | investigate `[namespace/]kind/name`; alone, the selected row |
| `:map <target>` | map around a resource |
| `:explain <rule>` | the knowledge pack entry of a rule |
| `:ns <a,b>` / `:ns all` | change the namespace scope and collect again; refused while a collection runs |
| `:find <text>` (or `/`) | filter the list on screen; elsewhere, search every resource; alone, clear |
| `:select <query>`, `:select all`, `:select none` | mark resources ([Selection](#selection)) |
| `:selection [summary\|compare\|investigate\|clear]` | the marked resources and what acts on them |
| `:correlate <target>` | correlate the marked resources with one other |
| `:doctor`, `:version`, `:explain`, `:cases ...`, `:incidents ...`, `:ask list`, `:ask tools`, `:models list`, `:console settings show` | run that k8g command ([k8g commands](#k8g-commands)) |
| `:ask <your words>`, or words that are no command | ask K8G about a resource ([Ask K8G](#ask-k8g)) |
| `:sort [column] [asc\|desc]` | sort the list; alone, back to the default order |
| `:open <n>` | open row n |
| `:ask` (or `a`) | ask the AI a fixed question about the selected row or the open page |
| `:cancel` (or `x`) | cancel the AI questions, k8g command or selection action running |
| `:scan` (or `r`) | collect again |
| `:overview` ... `:help` | go to a screen |
| `:quit` (or Ctrl+C) | leave at once; `q` asks first |

`--plain` mode prints each screen as numbered text and reads one line at a
time: a number opens a row, `n` (or `next`) and `prev` page, `b` goes
back, and every command above works, as do a page's letter buttons (`y`,
`v`). It is used automatically when stdin or stdout is not a
terminal or `TERM=dumb`, so it also works over pipes and with screen readers.

When a collection fails, Overview says so: an `ERROR` badge with
`Collection failed`, the cause, wrapped to the width (long paths break
between their parts, never cut at the edge), and a WHAT TO DO section that
starts with the advice `k8g doctor` gives for the same error (a missing
context: `kubectl config get-contexts`, `--context NAME`, unset a stale
`KUBECONFIG`), then the keys (`r` retries,
`:doctor` checks the connection, `:ns` narrows the scope when the account
may not list everything, `--context` and `--kubeconfig` pick another
cluster, `--file` opens a saved snapshot). The `K8G` badge in the header is
green after a collection with nothing above info, yellow or red with
warnings or critical findings, red while the last collection failed, and
neutral while collecting. A failed investigation opens the same kind of page.

### Command line

After `:`, up to seven suggestions follow what you type, case-insensitive:
names that start with it first, then names that contain it, each with one
line on what it does; the whole list is never shown. Up and Down or Tab pick
one, Enter runs it (or fills the line when it needs a value), Esc closes
the line, and a click runs a suggestion. After a command they suggest its
arguments: rules after `:explain `, resources after `:investigate ` and
`:map `, namespaces after `:ns `, filters after `:select `, and each k8g
command's flags and values (`:cases list --status ` offers `open`, ...).
Words that are no command offer `Ask K8G: <your words>`.

### Search

`/` (or `:find <text>`) filters the list on screen as you type: Findings,
Incidents, Coverage, the Map chooser and a tree's linked resources, the
search results, a selection, an AI answer and a command's output. A count
line says `12 of 1000 findings match 'exemple'`, the matching text is
highlighted, Enter keeps the filter and Esc (or `:find` alone) clears it.
Case does not matter, space, `-`, `_`, `.`, `/` and `:` are the same
character, and several words must all match, so `exemple pod` finds
`shop/exemple-pod`.

Where there is no list (Overview, Help, Preferences, a finding), `/` opens
**Find**: every resource of the snapshot, by name, `namespace/name`, kind
and labels, ranked exact, then prefix, then substring, then the most
severe. Each row shows the kind, namespace, name and its worst finding.
Enter opens the resource's findings (with `[v] Investigate` and `[l] Map (locate it)`)
or, without findings, its map. A filtered list also offers `also N
resources match` to continue in Find. The search index is built once per
collection; with 10,000 resources a keystroke takes a few milliseconds.

### Selection

Space marks the resource of the selected row in any resource list
(Findings, Incidents, Map, Find, an answer's pointers) and moves on;
Shift+click marks every row from the selected one to the clicked one. A
mark column shows `✓` (`+` in ASCII), and the footer shows `N SELECTED`
with the keys. `:select` marks by query:

```text
:select web kind:pod ns:shop label:app=web owner:deploy/web node:ip-1 status:failing
:select status:failing,pending   # any of
:select all       # every row the list shows, after its filter
:select none      # clear
```

The query runs on K8G's selection engine (`k8g select`, see
[correlate.md](correlate.md)): every filter must hold, the kind is Pod
unless `kind:` says otherwise, and `status:` takes its states (`failing`,
`pending`, `not-ready`, `restarting`, `healthy`, `with-findings`, several
with commas). `problem` and `ok` stand for `with-findings` and `healthy`;
a severity (`status:critical`) is refused there, since the engine selects
by state. The selection holds at most 5,000 resources, survives
sorting and filtering, and is kept across collections by identity: marks
whose resource is gone are dropped with a note. `:selection` opens the
marked resources with `[y] Summary`, `[d] Compare with the rest`, `[w]
Correlate with...` and, for up to three, `[v] Investigate each`. The
correlate picker lists first what the marked resources are worth
correlating with (`correlate.Related`: the Nodes of the failing ones,
what they read, the Services that select them, Services with no ready
endpoint), then every resource; `:correlate node-3` or `:correlate
shop/deployment/db` picks one directly. Each result page is a background
job (`x` cancels) and shows its `CLI` line, the `k8g select` or `k8g
correlate` command with the same flags and the console's `--file` (`-n`
or `-A` live). A selection marked by hand is named with `--ref` (six at
most) or, for more, `--refs-file`. `[a] Ask AI` on a correlation asks
`selection/correlation`; a summary or comparison has no question of its
own.

### Ask K8G

Type what you want to know, such as `:ask my shop web app is down, why?`,
or the words alone after `:` and pick `Ask K8G: ...`. K8G routes the words
on this machine to one of its [fixed questions](ai/ask.md) and a resource
of the snapshot; the words themselves are never sent to a model, logged or
written. With several possible resources it lists them and asks which;
with none it says so; it never guesses. Before asking it shows `Question:
... · Target: ...`, who will answer and the CLI commands that do the same
(`k8g ask workload/why-down shop/Deployment/web --file ...` and `k8g ask
--text '...'`, the only place the typed words appear, on screen); Enter
asks, Esc cancels. Routing is `ask.Route` over the snapshot's workloads
and Pods, in Portuguese or English (`meu app checkout caiu`, `o db esta
lento`, `why is web down`). A coverage question needs no resource;
questions other than `workload/why-down` need a model, and
`workload/rightsize` needs usage history (`:rightsize`).

The answer shows the most likely cause first, then what else could explain
it, the read-only checks to make, the evidence it cites, and the resources
it points to, which open like search results. With a model it carries the
`AI` badge and `UNVERIFIED`; without one, K8G answers from the snapshot's
evidence by itself and the page says `no model, not AI`. On a failing
workload or incident, `a` offers `Why is this down?` first, with or
without a model. Without a model (or with AI answers off) the answer is
`WhyDownFallback`: K8G's top ranked hypothesis or its most specific
finding, the related resources whose relation holds, alternatives and one
read-only check. Any AI answer that points to resources (`Answer.Pointers`)
lists them under `POINTS TO` as rows that open. The answer language is
`ai.language` (`en` or `pt-BR`): `--language` or `ai.language` of
`--config` set it for the run and lock the setting, and the two, or either
and the settings file, disagreeing stops the console, as for `k8g ask`.

With a model, AI tools are on by default, as for `k8g ask`: the model may
run K8G's read-only tools over the question's snapshot (bounded, every call
logged), and the answer page lists each call under `K8G RAN FOR THE AI`
with its label, tool, arguments, outcome, reason, whether it was cached,
time, size and the k8g command that shows the same data; a `[T1]` citation
names its tool. `ai.tools` (`on`, `off`) of the settings turns them off;
`--ai-tools` (and `--ai-tools-max-calls`) or `ai.tools` of `--config` set
it for the run and lock the setting, and a disagreement stops the console.

`ai.structured-output` and `ai.deep-review` (`on`, `off`, default `off`)
are the console's `--model-structured-output` and `--model-deep-review`
(see [providers](ai/providers.md)). Structured output needs an
OpenAI-compatible provider or `azure-openai` in `ai.provider` and applies
to an answer given without K8G's tools; a deep review applies after the
model ran them. Neither applies to a terminal AI CLI, so either one on with
`ai.cli` is refused, on the command line as well. The flag locks the
setting for the run, a flag and the file that disagree stop the console,
and with the model named by flags a value in the file is refused rather
than ignored.

### k8g commands

The console runs a closed list of k8g commands, the ones that only read and
fit a page:

| Command | Why |
|---|---|
| `:doctor` | checks the console's kubeconfig, context and model flags; with `--file` it still checks the current kubeconfig, not the file, and its page says so |
| `:version` | the build |
| `:explain [rule]` | the rule list (`:explain <rule>` stays the console's own page) |
| `:cases list\|show --id\|metrics\|verify` | the cases of `--db` |
| `:incidents list\|show --id\|report --id` | the incidents of `--db` |
| `:k8g select ...`, `:k8g correlate --with kind/name ...` | the CLI's own report of a selection (`--selector`, `--owner`, `--node`, `--name`, `--status`, `--kind`, `--limit`, `--compare`, `--rows`, `--page`, `--window`); `:select` and `:correlate` alone stay the console's |
| `:slo list\|status [name...]`, `:sla list\|status\|report [name...]` | the declarations of the console's `--sre-file` (`--at`, `--period`); one SLO name shows its burn rates, alerts and forecast; refused without it |
| `:rightsize [kind/name]` | requests, limits and HPA advice (`--selector`, `--since`, `--rank`, `--patch`, which only prints a preview) |
| `:ask list`, `:ask tools`, `:models list`, `:console settings show` | what can be asked, the read-only tools the AI may run, the model profiles, these settings |

Each runs this same k8g binary as a subprocess with an argument list,
never a shell, with `--color=never`, `K8G_NO_WELCOME=1`, the console's
`--config` (made absolute, for every command, so a run follows the same
declarations) and the console's flags the command takes (`--kubeconfig`,
`--context` and the model flags for `doctor`; the cluster flags, or the
console's `--file`, for `select`, `correlate` and `rightsize`; `--db` for
cases, incidents, slo and sla; `--sre-file` for slo and sla;
`--prometheus-endpoint`, only when the console was given one, for
rightsize; the scope as `--namespace` for what reads the cluster).
Every argument is checked against letters, digits and `. _ : @ + = -`, at
most 128 characters and twelve arguments; only the listed flags and
values are accepted (a resource takes one or two `/`, a list commas), and
`--db` is the console's own: a `--db` file that does not exist is never
created, and every command the console runs on it opens it read-only, so
it is never migrated, never made private and never written. A file of an
older schema is refused with the command that upgrades it. A reader of a
WAL database may still add the `-wal` and `-shm` files beside it, with the
database file's mode, so the directory must be writable. A run stops after two
minutes (six for `rightsize`, which reads up to five minutes of usage
history) or at 2 MiB or 20,000 lines of output, `x` cancels it, and one
runs at a time.
The output is sanitized like cluster text and opens as a `COMMAND` page
with the exit code; lines are cut at the edge so tables stay aligned,
Shift+left/right (or `<` `>`) scroll sideways, and `/` filters the lines.
Every run is recorded in `console-audit.log`: who, the command and its exit
code, never the output, and the console's own flag values by name only.

The rest is not offered: `scan`, `watch` and `serve` run long or take the
terminal; `investigate`, `map` and `explain <rule>` are console pages
already; commands that write (`cases ack`, `config import`, `console
settings set`, remediation, `--out`, `--replace`) or reach new places
(`models test`, integrations) belong in a terminal, where you see and own
what they do.

## AI answers

With a model configured, `a` (or `:ask`) on a finding, an incident, an
investigation or the Coverage screen offers that item's
[fixed questions](ai/ask.md); the answer opens as a page with an `AI` badge,
the model, `unverified`, the evidence it cites and any command it suggests
under RUN IT YOURSELF, marked "only reads the cluster" or "check it
yourself before you run it". It is never a chat and never runs anything.

The model comes from the same flags as `investigate` (`--model-endpoint`
and `--model`, `--model-provider`, `--model-config`) or, without them,
from [Preferences](#preferences). `--ai-answers` (or `ai.answers` in `--config`,
or the setting) chooses the mode:

- `on-demand` (the default with a model): `a` asks;
- `auto`: opening a finding or an investigation asks its first question in
  the background and shows the answer in an AI section of the page; each
  item is asked once per collection;
- `off` (the default without a model): nothing is sent.

Questions run in the background like investigations, at most two at a
time, with a spinner in the header; `x` or `:cancel` stops them. An answer
is kept for the item and question until the next collection; one that
finishes after a new collection is dropped with a warning instead of
showing over newer data. Without a model, `a` says how to set one up.

A model outside this machine gets pseudonyms and the egress guard, as in
`investigate`; `--model-egress-dry-run` is refused here because it would
print over the screen (Preferences has a preview). Each question is recorded
in `console-audit.log` next to the settings file: who asked which question
about what, with which model, and whether data left the machine, never the
content.

## Preferences

`p` (or `,`, `:preferences` or `:settings`) opens the console's settings; its tab looks
like every other one, its key letter highlighted. Enter, a click or a number changes the selected
setting: a list of values for a choice, the input line for text (`~` is
your home; nothing else is expanded); `u` returns it to its default.
The changed row shows it was saved: a green `SAVED` badge, then `saved
to` and the file, for four seconds; a reset or an import marks every row.

The screen opens with one line, `NOW`, saying what the settings add up to
(which terminal AI CLI, provider or local model answers, or that nothing
does), and a box describing the selected setting: what it decides, its
default and its flag. Settings are grouped by what they decide: where
answers come from, privacy, how the console answers, and display. Each row
shows the value in force and where it comes from (`set here`, `default`,
or the flag that locks it for this run); a setting the current choice
ignores (the provider and keys while a terminal AI CLI answers) says so
instead of a value. `k8g console settings show` prints the same groups.

| Setting | Values | Flag |
|---|---|---|
| `ai.provider` | a provider preset (`openai`, `anthropic`, `gemini`, ...), unset for a model on this machine | `--model-provider` |
| `ai.endpoint` | the model server URL | `--model-endpoint` |
| `ai.model` | the model name | `--model` |
| `ai.key-env` | the NAME of the environment variable holding the key | `--model-api-key-env` |
| `ai.key-file` | a key file, mode 0600 and yours | `--model-api-key-file` |
| `ai.allow-external` | `on`, `off` (default) | `--model-allow-external` |
| `ai.cli` | a terminal AI CLI preset whose program is on `PATH` (`claude-code`, `codex`; the screen lists only those found): your own signed-in CLI and its subscription, run in a sandbox ([details](ai/providers.md#terminal-ai-clis)); choosing one shows a consent note (usage counts against your subscription, questions go to its service, it runs in an OS sandbox) and also turns `ai.allow-external` on; the name only, never a path. `Test the AI connection` then sends `k8g models test`'s question through it | `--model-cli` |
| `ai.answers` | `on-demand`, `auto`, `off` | `--ai-answers` |
| `ai.language` | `en`, `pt-BR`: the language K8G answers in (unset: the model's own, English in practice) | `--language` |
| `ai.tools` | `on`, `off`: whether the model may run K8G's read-only AI tools while it answers (unset: on) | `--ai-tools` |
| `display.color` | `auto`, `always`, `never` | `--color` |
| `display.glyphs` | `unicode`, `ascii` | |
| `display.message-seconds` | 2 to 30: how long footer messages stay (errors a little longer) | |

The intro's bar fills with the first collection's real progress (one step
per list read, never moving backward), with what is read and `N of M` under
it, then `analyzing` once every list is read; a saved file reports no
progress, so the bar sweeps without numbers. A later refresh shows the same
`N of M` in the header.

`display.intro` was removed: the intro plays during the first collection
wherever it can (a terminal large enough, not `--plain`). A settings file
that still has it loads, the Preferences screen says the setting was removed,
and the next change drops it; `k8g console settings set display.intro`
refuses it by name.

No setting takes a key: only the name of a variable or the path of a
private key file, and the key itself is never stored or shown. Turning
`ai.allow-external` on first says what leaves the machine and offers a
preview of the exact request, built from the current snapshot and not sent.
A non-loopback endpoint with it on is allowed for that host only, as
`--model-allow-nonloopback` with `--model-allowed-host` would. Actions at
the bottom test the connection (the same request as `k8g models test`; a
failed test changes nothing), preview the requests, and export or import a
[backup](#backup). Changes apply at once: a new model is used by the next
question, and color, glyphs and message time redraw immediately.

The font, its size and the terminal's colors belong to the terminal
program; a terminal program cannot set them, so they are not settings.

The settings live in `k8g/console.json` in your user config directory
(`--console-settings` names another file). Only the console reads it: no
other command, so nothing set here changes the CLI. It is written
atomically with mode 0600 and refused, with the reason, when it is a link,
belongs to another account, is writable by others, or has an unknown field
or invalid value. A flag that declares a setting locks it for that run
(`set by --model (locked)`), and a flag whose value differs from the file
stops the console, naming both; model flags lock every AI connection
setting. The egress flags (`--model-egress-policy`, `--model-egress-audit`,
`--model-send-identifiers`) and `--model-timeout` have no setting: they
apply to a model from the settings exactly as to one from flags, with the
same checks (a policy file that does not load stops the console). Every
change goes to `console-audit.log` next to the file, with the time, the
account, the setting and its old and new values.

`display.timezone` is the zone every time on screen is shown in, the
Overview's and the action log's alike: `local` (this machine's, the
default), `UTC` or `America/Sao_Paulo` (Brasília time). Reset every
setting to its default, among the actions, asks first and resets on a
second Enter within five seconds; the reset is audited with the settings
it cleared, and flags still declare what they declare.

From the shell, `k8g console settings show`, `set <setting> <value>`,
`unset <setting>` and `reset --yes` do the same, with the same checks and
audit. A change
on the Preferences screen is applied on top of the file as it is then, so a
change made from the shell while the console runs is kept; one that now
contradicts a flag of the running console is refused.

### Action log

Preferences > Action log shows what the console did for you as a log,
newest first: one line per collection, investigation, k8g command, AI
question and AI test, with its time, a level (INFO when it went through,
WARN when refused or cancelled, ERROR when it failed or timed out) and
key=value fields: `action`, `target`, `status`, `took` and `result` (a
collection's findings and incidents, a command's exit code, the first line
of an error). It is a record of actions, not of changes: changes stay in
`console-audit.log`.

The log is `console-history.jsonl` next to the settings file, mode 0600,
refused when it is a link, belongs to another account or others can write
it. It keeps the newest 500 actions: past that the oldest are dropped, so
it always holds the latest and never grows without bound. It never holds
what a command printed or a secret: a token in a command or an error is
redacted before it is written. A damaged line is skipped and counted; a
log that cannot be written never stops the console, and its page says the
last action was not logged.

`c` on the page asks first; a second `c` within five seconds clears the
log, and the clearing goes to `console-audit.log`. From the shell,
`k8g console history` shows the same log (`-o json` or `-o yaml` for
machines) and `k8g console history --clear` empties it.

## SRE

`s` (or `:sre`) opens the SRE screen: the SLOs of `--sre-file` with their
state, attainment and error budget, and the SLAs over their current
period. It reads them as `k8g slo status` and `k8g sla status` do, with
the console's `--db` and the Prometheus of the file; nothing is read
before the screen is opened, and `r` reads again with a new snapshot.

| Key | On | Does |
|---|---|---|
| `y` | the screen, a resource, an SLA | the period: `24h`, `7d`, `30d`, this or last month, or typed (`YYYY-MM`, `A..B` with dates or RFC 3339 times, `Nh`, `Nd`) |
| `n` | the screen | a new SLO: a form |
| `l` | the screen | a new SLA: a form |
| `v` | the screen, an SLO | a resource: its SLOs over the period and its incidents from `--db` |
| `n` | a resource | an SLO for it from a template: availability from kube-state-metrics (Deployment, StatefulSet, DaemonSet, Pod) or the time without an open incident |
| `w` | an SLO or SLA | edit it in a form |
| `d` | an SLO or SLA | remove it, after `1` confirms |
| `w` | a form | save |
| `v` | a form | preview: the declaration as it would be written, and what a save would refuse |

`:sre namespace/kind/name` opens a resource directly; `v` on the screen
lists the Pods and workloads of the snapshot, filtered with `/`.

The screen opens with two strips, each figure in a fixed place under its
label: RELIABILITY counts the SLOs `ok`, `at-risk` and `exhausted`
(`met` and `below` over a chosen period) and the SLAs breached, out of
all of them; INCIDENTS, with `--db`, counts the episodes of the period
in the cluster and namespaces the console observes and gives their mean
MTTD, MTTA, MTTR and MTBF, as `k8g cases metrics` computes them (the
last 30 days when each SLO keeps its window); a dash is a time no
episode has yet. A zero is dim and a problem has its state's color. The
SLO table shows each objective, attainment, error budget left and, over
the SLOs' windows, the burn rate of the last hour (`1x` spends the
budget exactly in the window, above it faster). A breached SLA reads
`breached` without "so far": it stays breached for the rest of its
period. Its page shows each commitment, the credit it would give (text
only) and the episodes that missed a response time. In `--plain`, where
`n` is this screen's button, `next` and `prev` page through it.

Each SRE figure comes with the k8g command that gives it from a
terminal, under an IN A TERMINAL heading, after a `$` prompt: the
incident strip's `k8g cases metrics` (all the observed namespaces in one
`--namespace a,b`, `--since 30d` for a period that ends now), an SLO's
`slo status`, an SLA's `sla status`, a resource's `slo report`. Every
one quotes what needs quoting and breaks only between arguments, with a
trailing `\`, so its lines paste as one command. It is drawn in blue, a
color no key or state uses. `e` (Copy command), or one click on any line
of the command, copies it whole as one line; this holds for every
command the console shows, the read-only commands of an AI answer and
the k8g commands it ran included (a command that would change something
is shown but not copied by a click): the console sends it to the
terminal's clipboard (OSC 52) and, where the terminal ignores that (VTE
ones such as GNOME's), `k8g` runs `wl-copy` or `xsel` with the command
on stdin, never through a shell. A resource's incidents are those of the
cluster the console observes, also when `--db` records several clusters;
its command carries that `--cluster`. The screen loads in modules: the
declarations first, then the SLOs, the SLAs, a chosen period and the
incidents, each on its own, so a slow one (an SLA evaluates its SLOs
again) never holds back the others. Each section shows its figures as
soon as its module has them; one still loading shows its bar and count,
and the header line lists what is left (`loading: SLAs 30 of 150`). A
period change or a save stops the load running and starts again.

A form lists the fields of an SLO (name, objective, window, service,
description, resource, then what it measures: a ratio, a latency or
incidents, with their queries or scope) or of an SLA (party, service,
owner, period, time zone, effective dates, then its availability
commitments with credit tiers, maintenance windows and response times,
each a sub-form). Enter changes a field: a list for a choice, toggles for
several, the input line for text, where an empty value clears an optional
field. Nothing is written until `w`: the declaration is then checked with
the whole file and the declarations of `--config` (as `k8g slo validate`
does), and a refused one keeps the form open with the reason. Esc over
unsaved changes warns once; `r` over them is refused.

The console writes only `--sre-file`, on this machine, the way `k8g slo
set` does: the same checks, comments and order kept, the file replaced
atomically (0600, never through a symlink), refused when it changed while
the form was open, and each change recorded first in `sre-audit.log` next
to the file, with who made it and `via: console`, and in the console's
audit log. Declarations in `--config` are shown and never changed. Without
`--sre-file` the screen says how to start with one; a new file is created
on the first save. Every form has its shell command: `k8g slo set`, `k8g
sla set`, `k8g slo remove`, `k8g slo report --for` (see
[SRE](sre.md#changing-declarations)).

## Backup

`k8g config export` writes your K8G settings to one new file, and `k8g
config import` restores them, for example after reinstalling a machine:

```bash
k8g config export --out k8g-backup.tgz --config k8g-config.json   --model-config models.json --local-rules rules.json --learned-pack ~/k8g/learned
k8g config import k8g-backup.tgz --dry-run      # the plan, nothing written
k8g config import k8g-backup.tgz --replace --learned-pack ~/k8g/learned   # replace what differs, keeping .bak copies
```

It holds the console settings, the `--config` file, the model profiles, a
local rules file and learned packs; `--include-db --incidents-db FILE` adds
the incidents database, which holds cluster data and can be large. It never
holds key material: API keys, key files, the Evidence Vault key, the
ranking event key, tokens, webhook secrets, or anything of the lab
remediation state (approvals, nonces, audit chain). Only the names of the
variables and the paths of the files that hold keys are kept, and the
import lists each key to provide again and where.

The file is a tar.gz with a `manifest.json` (format version, K8G version,
time, account, and per entry its kind, origin, size and SHA-256), created
new with mode 0600. It holds endpoints and host names: keep it private, or
seal it with `--encrypt-key-file` and a key from `k8g store new-key`
(import with `--key-file`).

Import writes nothing until the whole backup checks out: the manifest and
every checksum; no absolute names, `..`, links or devices; known kinds;
sizes within bounds; a format no newer than this K8G; and each file
against the checks of the command that owns it. It prints the plan
(create, replace or unchanged, with a summary of the differences);
replacing needs `--replace` and keeps the old file as
`<name>.bak-<time>`; `--only console,models,...` restores some kinds.

Each kind restores only to a fixed place, which the plan shows:

| Kind | Where it goes |
| --- | --- |
| `console` | the console settings file (`--console-settings`), always |
| `cli`, `models`, `rules` | back where it was under your home directory, ending in `.json` (rules also `.yaml`, `.yml`); from elsewhere, `--dest DIR` |
| `db` | the file named by `--incidents-db FILE`; without it, back where it was only inside K8G's config directory (`k8g/` in your user config directory, e.g. `~/.config/k8g`), ending in `.db` |
| `learned` | the directories named by `--learned-pack DIR`, one per pack in the backup's order; without them, back where it was only inside K8G's config directory; only a generation's own files |

An incidents database is never replaced while another process has it
open (the import stops and says so). A `-wal` or `-shm` file beside the
target belongs to the database there now: restoring then needs
`--replace`, and both move aside with the old file as
`<name>.bak-<time>-wal` and `-shm`, so the `.bak` copy still opens with
its own unsaved writes and the restored file shows only the backup's.

`--dest DIR` puts every entry but the console settings under `DIR` by its
name in the backup. An import never writes under a hidden directory (other
than the way to K8G's config directory), through a symbolic link (a linked
file or any linked directory on the way), or over anything but a regular
file, so a backup cannot aim a file at `~/.ssh`, a shell profile or an
autostart entry. Exports and imports are recorded in
`backup-audit.log` next to the console settings, with the account, kinds,
paths and checksums, never content.

In the console, Preferences exports a backup of what the console run uses
(its settings, `--config` and `--model-config`) and imports only the
console settings, asking before it replaces them; it shows the `k8g config
import` command for the rest.

## Terminals

The full-screen view needs at least 50x12 and redraws on every resize; a
smaller window shows a message until it is enlarged. On a short terminal the
header gives way so lists keep three visible rows. Colors follow `--color`
(`auto`, `always`, `never`), `NO_COLOR` and `TERM=dumb`; only the 16 standard
colors, bold, faint and reverse are used. Symbols need a UTF-8 locale and
fall back to ASCII (`*` `+` `x` `o` `|-`), also under `TERM=linux`.

The console never queries the terminal (no background-color or cursor
report), so it and every other command start at once and no reply can
reach the shell. Input is parsed by a bounded parser: unknown sequences and
terminal replies are dropped and a paste is capped at 64 KiB. Frames use
synchronized output where the terminal supports it.

Validated on Linux in bash, zsh, fish, dash, BusyBox ash and sh, on Alpine
(musl), Debian, Ubuntu, Fedora, Amazon Linux 2023 and BusyBox, under
`xterm-256color`, `xterm`, `screen`, `vt100` and `linux` terminal types,
including resizes while running. The release build (`.goreleaser.yaml`)
targets macOS, and it builds for Windows from source, where it turns on
escape-sequence processing; it has not been run on either yet.

## Safety

The console has no write path to the cluster: it lists and analyzes, runs
investigations in-process and accepts only the commands above, never a
shell; the k8g commands it runs are a closed list of read-only ones, run as
an argument list. The only files it writes are its own settings, their
audit log, the backups you ask for and the `--sre-file` changes saved on
the SRE screen, each recorded in `sre-audit.log`. An AI answer never triggers an action and never
changes data. Text from the
cluster is sanitized before it is drawn, so object names,
reasons or messages cannot carry terminal escapes, bidirectional overrides
or zero-width characters. A pasted line never submits a command, input is
bounded, and `:ns` is validated like `--namespace`. The terminal is restored
(alternate screen, mouse reporting and raw mode off) on exit, Ctrl+C, a
termination signal or a crash.
