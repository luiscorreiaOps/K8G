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
| `,` | Settings | the console's own settings: its AI model and how it draws | change the setting |
| `h` `?` | Help | keys, commands and the safety statement | |

[Console screen map](console-screens.md) shows how screens and pages
connect, generated from the console and checked by a test.

The finding detail shows the observation, the next step, the rule's entry
from the built-in knowledge pack and the evidence references, with
`[1] Investigate` and `[2] Map`. The investigation shows the runbook steps,
the hypotheses ranked by evidence (confirmed, supporting, contradicted), the
candidates without evidence yet, recent changes and the findings in scope.

![Investigation page: runbook steps, a confirmed hypothesis and findings in scope](images/console-investigation.svg)

![Map: ownership tree of a Deployment down to its Node, with linked resources](images/console-map.svg)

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
- **Commands:** `:` opens a command line, Tab completes the command name.
- **Sorting:** Findings, Incidents and Coverage sort by a column.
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

To copy text, press `s` for text mode: the console hands the mouse to the
terminal, so a drag selects text and the terminal's own copy works; the
header and the footer show `TEXT MODE`, the footer says how to leave it, and every key still works. Press `s` again or Esc to give
the mouse back to the console; the screen is redrawn then, which clears a
selection left on it. Most terminals also select with Shift+drag
(Option+drag on macOS) without leaving mouse mode.

| Command | Does |
|---|---|
| `:investigate <target>` (`:inv`) | investigate `[namespace/]kind/name`; alone, the selected row |
| `:map <target>` | map around a resource |
| `:explain <rule>` | the knowledge pack entry of a rule |
| `:ns <a,b>` / `:ns all` | change the namespace scope and collect again; refused while a collection runs |
| `:find <text>` (or `/`) | filter findings and incidents; empty clears |
| `:sort [column] [asc\|desc]` | sort the list; alone, back to the default order |
| `:open <n>` | open row n |
| `:ask` (or `a`) | ask the AI a fixed question about the selected row or the open page |
| `:cancel` (or `x`) | cancel the AI questions running |
| `:scan` (or `r`) | collect again |
| `:overview` ... `:help` | go to a screen |
| `:quit` (or Ctrl+C) | leave at once; `q` asks first |

`--plain` mode prints each screen as numbered text and reads one line at a
time: a number opens a row, `n`/`p` page, `b` goes back, and every command
above works. It is used automatically when stdin or stdout is not a
terminal or `TERM=dumb`, so it also works over pipes and with screen readers.

## AI answers

With a model configured, `a` (or `:ask`) on a finding, an incident, an
investigation or the Coverage screen offers that item's
[fixed questions](ai/ask.md); the answer opens as a page with an `AI` badge,
the model, `unverified`, the evidence it cites and any command it suggests
as text, marked read-only or "not run and not endorsed". It is never a
chat and never runs anything.

The model comes from the same flags as `investigate` (`--model-endpoint`
and `--model`, `--model-provider`, `--model-config`) or, without them,
from [Settings](#settings). `--ai-answers` (or `ai.answers` in `--config`,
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
print over the screen (Settings has a preview). Each question is recorded
in `console-audit.log` next to the settings file: who asked which question
about what, with which model, and whether data left the machine, never the
content.

## Settings

`,` (or `:settings`) opens the console's settings; the tab carries a gear
(`*` without Unicode). Enter, a click or a number changes the selected
setting: a list of values for a choice, the input line for text (`~` is
your home; nothing else is expanded); `u` returns it to its default.

| Setting | Values | Flag |
|---|---|---|
| `ai.provider` | a provider preset (`openai`, `anthropic`, `gemini`, ...), unset for a model on this machine | `--model-provider` |
| `ai.endpoint` | the model server URL | `--model-endpoint` |
| `ai.model` | the model name | `--model` |
| `ai.key-env` | the NAME of the environment variable holding the key | `--model-api-key-env` |
| `ai.key-file` | a key file, mode 0600 and yours | `--model-api-key-file` |
| `ai.allow-external` | `on`, `off` (default) | `--model-allow-external` |
| `ai.cli` | a terminal AI CLI preset whose program is on `PATH` (`claude-code`, `codex`): your own signed-in CLI and its subscription, run in a sandbox ([details](ai/providers.md#terminal-ai-clis)); needs `ai.allow-external` on; the name only, never a path | `--model-cli` |
| `ai.answers` | `on-demand`, `auto`, `off` | `--ai-answers` |
| `display.color` | `auto`, `always`, `never` | `--color` |
| `display.glyphs` | `unicode`, `ascii` | |
| `display.intro` | `on`, `off`: the animation during the first collection | |
| `display.message-seconds` | 2 to 30: how long footer messages stay (errors a little longer) | |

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

From the shell, `k8g console settings show`, `set <setting> <value>` and
`unset <setting>` do the same, with the same checks and audit. A change
on the Settings screen is applied on top of the file as it is then, so a
change made from the shell while the console runs is kept; one that now
contradicts a flag of the running console is refused.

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

In the console, Settings exports a backup of what the console run uses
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
shell. The only files it writes are its own settings, their audit log and
the backups you ask for. An AI answer never triggers an action and never
changes data. Text from the
cluster is sanitized before it is drawn, so object names,
reasons or messages cannot carry terminal escapes, bidirectional overrides
or zero-width characters. A pasted line never submits a command, input is
bounded, and `:ns` is validated like `--namespace`. The terminal is restored
(alternate screen, mouse reporting and raw mode off) on exit, Ctrl+C, a
termination signal or a crash.
