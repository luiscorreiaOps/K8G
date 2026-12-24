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
| `:scan` (or `r`) | collect again |
| `:overview` ... `:help` | go to a screen |
| `:quit` (or Ctrl+C) | leave at once; `q` asks first |

`--plain` mode prints each screen as numbered text and reads one line at a
time: a number opens a row, `n`/`p` page, `b` goes back, and every command
above works. It is used automatically when stdin or stdout is not a
terminal or `TERM=dumb`, so it also works over pipes and with screen readers.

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

The console has no write path: it lists and analyzes, runs investigations
in-process and accepts only the commands above, never a shell. Text from the
cluster is sanitized before it is drawn, so object names,
reasons or messages cannot carry terminal escapes, bidirectional overrides
or zero-width characters. A pasted line never submits a command, input is
bounded, and `:ns` is validated like `--namespace`. The terminal is restored
(alternate screen, mouse reporting and raw mode off) on exit, Ctrl+C, a
termination signal or a crash.
