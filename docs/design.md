# Terminal design

The rules every K8G terminal surface follows: table output, logs and the
[console](console.md). They live in `internal/tui`, shared by all three, so a
severity or a coverage state looks the same everywhere.

## Mark

A fox head facing the viewer, sixteen columns by six lines of half blocks:
red fur, light inner ears, cheeks and muzzle, a grey nose. It appears in the
console overview only. Without color it is a solid silhouette; without
Unicode it is an ASCII drawing of the same size.

```text
██▄          ▄██        /\            /\
████▄▄▄▄▄▄▄▄████        | \__________/ |
███▀▀██████▀▀███         \   o    o   /
▀██████████████▀          \          /
   ▀▀██████▀▀              `-.    .-'
      ▀▀▀▀                    `\/'
```

Elsewhere the brand is a badge, `k8g` in reverse video (`[k8g]` without
color). In the console header the badge doubles as a status light: the
color of the worst finding in the snapshot, green when there is none.

## Lists

Every list has an order people can predict: the most urgent first, then the
largest, then by name, with ties broken by name so a snapshot always prints
the same way. Findings go by severity, then resource and analyzer; incidents
by severity, then how many findings they group; coverage rows by state
(failed, partial, unavailable, complete), then resource. Resources are
written as kubectl does (`deployments.apps`, `pods`). A list that
`--ranking` ordered keeps the learned order, and a sequence (investigation
steps, a pack's history) keeps its own.

`k8g doctor` groups checks by area (cluster, AI model, telemetry, analysis,
guardrails, data, notifications), working checks first in each, then what
needs attention with its fix, then what was not configured, and ends with a
tally. On a terminal long details are cut to the window; the attention list
keeps them whole.

## Color

Color marks meaning, never decoration, and is never the only signal: every
colored token is also a word (`critical`, `partial`, `confirmed`) or a
symbol with an ASCII fallback.

| Role | Style | Used for |
|---|---|---|
| Critical | bold red | critical severity, failed lists, contradicted hypotheses |
| Warning | yellow | warning severity, partial coverage, supporting evidence |
| Info | cyan | info severity |
| OK | green | complete coverage, confirmed hypotheses, the read-only badge |
| Keyword | yellow | what to type or press: keys, commands, rule IDs |
| Meta | faint | secondary text: IDs, counts, hints, caveats |
| Strong | bold | headings and column headers |
| Selection | reverse video | the selected row |

Only the 16 standard ANSI colors plus bold, faint and reverse, so light and
dark themes, old terminals and multiplexers render it. Color is on for a
terminal only, and `NO_COLOR`, `TERM=dumb` or `--color=never` turn it off.
JSON, YAML, MCP over stdio and completion scripts are never colored.

Tables are colored after alignment: `tabwriter` lays out plain text, then
only anchored tokens are tinted (a status cell at its column's offset, the
banner, headers, caveat lines). Free text that happens to contain `critical`
is left alone, and alignment never shifts.

## Symbols

| Meaning | Unicode | ASCII |
|---|---|---|
| finding / severity | `●` | `*` |
| no finding | `○` | `o` |
| confirmed | `✓` | `+` |
| supporting | `◐` | `~` |
| contradicted | `✗` | `x` |
| tree | `├─` `└─` `│` | `|-` `` `- `` `|` |
| pointer | `›` | `>` |

Unicode needs a UTF-8 locale and is off for `TERM=dumb` and `TERM=linux`.
No emoji are used anywhere.

## Motion

One animation, only while work runs: a spinner beside the activity in the
console header (`⠋⠙⠹…`, ASCII `|/-\`), ticking every 120 ms and stopped when
idle, so an idle console uses no CPU.

## Layout

Header (mark, source, scope, activity, read-only badge), tabs, a rule, the
screen, an action bar on detail pages, a rule carrying the scroll position,
and a footer with the keys or the command line. Narrow terminals switch the
tabs to clickable letters; short ones let the header give way to the list.
