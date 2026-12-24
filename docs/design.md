# Terminal design

The rules every K8G terminal surface follows: table output, logs and the
[console](console.md). They live in `internal/tui`, shared by all three, so a
severity or a coverage state looks the same everywhere.

## Mark

A fox head in the brand red, eleven columns by four lines of half blocks: two
ears, a face that narrows to the snout, two eyes. It appears in the console
overview only, beside the snapshot's source facts. Without Unicode it is an
ASCII drawing of the same size.

```text
█▄       ▄█        /\       /\
██▀█████▀██        \ \_____/ /
 ▀███████▀          \ o   o /
    ▀█▀              `--v--'
```

Elsewhere the brand is a badge, `K8G` in reverse video (`[K8G]` without
color). In the console header the badge doubles as a status light: the
color of the worst finding in the snapshot, green when there is none.

## Lists

Every list has an order people can predict: the most urgent first, then the
largest, then by name, with ties broken by name so a snapshot always prints
the same way. Resources sort by namespace and name before kind, so a
workload sits next to its Pods. The text report of scan and its siblings
lists each resource once with its findings under it as a tree, resources by
their worst finding, then name; incidents go by severity, then how many
findings they group; coverage rows by state (failed, partial, unavailable,
complete), then resource. Status tables list working rows first, as doctor
does. Resources are
written as kubectl does (`deployments.apps`, `pods`). A list that
`--ranking` ordered keeps the learned order, and a sequence (investigation
steps, a pack's history) keeps its own.

`k8g doctor` groups checks by area (cluster, AI model, telemetry, analysis,
guardrails, data, notifications), working checks first in each, then what
needs attention with its fix, then what was not configured, and ends with a
tally. On a terminal long details are cut to the window; the attention list
keeps them whole. The report of scan, investigate, diagnose, replay,
incidents, topology and watch follows the same frame: a header, sections
under a titled rule, text wrapped to the window (at most 100 columns) and a
closing tally; complete coverage is one line, and only lists that were not
read in full are named. Tables on a terminal wrap a long last column under
itself and stop one cell short of the edge; pipes and files get whole rows.
Commands meant to be copied stay on one line.

## Color

Color marks meaning, never decoration, and is never the only signal: every
colored token is also a word (`critical`, `partial`, `confirmed`) or a
symbol with an ASCII fallback.

| Role | Style | Used for |
|---|---|---|
| Critical | bold red | critical severity, failed lists, contradicted hypotheses |
| Warning | yellow | warning severity, partial coverage, supporting evidence |
| Info | cyan | info severity, information messages, the text mode badge |
| OK | green | complete coverage, confirmed hypotheses, the read-only badge (`◈ READ-ONLY`) |
| Keyword | yellow | what to type or press: keys, commands |
| Kind | magenta | a resource kind (`Pod`, `Deployment`); the namespace is faint and the name plain or bold; also the console's opening bar and the quit question's frame |
| Rule | cyan | a finding rule (`pod.crash-loop`) |
| Meta | faint | secondary text: IDs, counts, hints, caveats |
| Strong | bold | headings and column headers |
| Selection | reverse video | the selected row |
| Brand | strong red (256-color 160; the theme's red on 16-color terminals) | the mark, the `K8G` badge and the short rule before a section title |

Only the 16 standard ANSI colors plus bold, faint and reverse, so light and
dark themes, old terminals and multiplexers render it. The brand red is the
one exception: a fixed 256-color red on terminals that have 256 colors. Color is on for a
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

Motion only while something is happening, so an idle console uses no CPU:

- the first collection opens on the mark, a line typed in faint text and a
  sweeping bar, for at least one second and as long as the collection
  takes; later collections never show it;
- a spinner beside each running job in the header (`⠋⠙⠹…`, ASCII `|/-\`),
  every 200 ms, with how long the job has run;
- a blinking cursor on the command line and the filter.

## Layout

Header (mark, source, scope, activity, read-only badge), tabs, a rule, the
screen, an action bar on detail pages, a rule carrying the scroll position,
and a footer with the keys or the command line. Narrow terminals switch the
tabs to clickable letters; short ones let the header give way to the list.
