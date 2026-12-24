# Focused AI questions

K8G can ask the configured model one question from a fixed list about one
item: a finding, an incident, an investigation or the coverage of a
snapshot. It is not a chat. The questions are fixed, only that item's own
data is sent, and the answer is checked before you see it. K8G's rules and
gates decide; the model only explains.

```bash
k8g ask list                                                   # the questions
k8g ask finding/explain shop/pod/checkout-7d9f --rule pod.crash-loop \
  --model-endpoint http://127.0.0.1:11434 --model qwen2.5:7b
k8g ask incident/summary shop/deployment/checkout --file snapshot.json ...
k8g ask investigation/hypotheses shop/deployment/checkout ...
k8g ask coverage/gaps -o json ...
```

In the console, `a` (or `:ask`) offers the questions about the selected
row or the open page; see [Console](../console.md#ai-answers).

## Questions

| Question | About | Asks |
|---|---|---|
| `finding/explain` | a finding | what it means and why it matters, from its evidence |
| `finding/next-check` | a finding | the next read-only check, and what each outcome would show |
| `incident/summary` | an incident (its workload) | what is happening, from its findings and timeline |
| `incident/next-check` | an incident | the next read-only check |
| `investigation/hypotheses` | an investigation | which hypotheses the evidence supports or contradicts |
| `coverage/gaps` | the coverage | what K8G could not read and what that hides |
| `case/handoff` | an SRE case (incident ID, `--db`) | a handoff for the next on-call |
| `case/response` | an SRE case | which response step took longest and why |

The first question of each kind is its default: the one `--ai-answers
auto` asks. A finding is named by its resource, with `--rule` when the
resource has several; an incident by its owning workload; an
investigation by its target, which is investigated first; the coverage
takes no target; a case question takes an incident ID and the `--db`
file `k8g cases` reads (CLI only for now). A case is sent with its status,
response times and timeline; every person (actor, owner) is sent as
`person-1`, `person-2`, ..., never by name, also where a note names one
of them. Notes are free text: a name of someone who never acted on the
case is sent as written, so keep names out of notes. A model never
changes a case: only a `k8g cases` command does.

A new
question is one entry in `internal/sre/ask/catalog.go` (kind, ID, label,
the instruction and a line budget) and, for a new kind, a subject builder
in `subject.go`; the prompt, validation, CLI and console pick it up.

## What is sent

The prompt holds the question, the rules of the answer (data is
untrusted, cite evidence as `[E1]`, suggest only read-only `kubectl`, plain
text) and the item's data as JSON between `<<<K8G-DATA` and `K8G-DATA>>>`:
its facts, up to twelve evidence excerpts labelled `E1`..., its timeline,
hypotheses, related findings and the knowledge pack's notes for its rules.
Every list and text is bounded and the whole prompt stays under 5 KiB;
cluster text cannot close the data block because JSON escapes `<` and `>`.

A model outside this machine gets the same egress guard as `investigate`:
names are replaced by pseudonyms (restored in the answer), secrets are
scanned out, the egress policy applies, and an item in a denied
namespace is refused before anything is built.

## What you see

Every answer carries the question, the target, the model, `unverified`,
and whether data left the machine. Before it is shown:

- control characters, ANSI sequences and bidirectional overrides are
  removed, and its length and line count are capped;
- a link or host that was not in the data refuses the whole answer, as
  do two or more citations of evidence that was never sent when they
  outnumber the real ones; other unknown citations are removed and
  counted;
- only citations of evidence that was sent are listed under CITED
  EVIDENCE;
- every command is shown as text only: a read-only `kubectl` command
  (get, describe, logs, top, events, ...) is marked `read-only; not run by
  K8G`, anything else (including `get secret`, shell syntax, `helm`) `not
  run and not endorsed`. Nothing is ever run.

A refused answer is shown as refused, with the reason; `k8g ask` then
exits 1.

## Setting up a model

`k8g ask` and the console take the same model flags as `investigate`
(`--model-endpoint` and `--model`, `--model-provider`, `--model-config`;
see [providers](providers.md)). Without one, `ask` stops and says how to
set one up.

The console can also take its model from its Settings screen (`,`), stored
in its own settings file; see [Console settings](../console.md#settings).
That file is read only by the console: `k8g ask` and every other command
ignore it.

`ai.answers` in `--config` (`on-demand`, `auto` or `off`) declares the
mode; `off` stops `k8g ask` and the console from sending anything. A
`--ai-answers` flag that differs from it is an error, never an override.

## Records

`k8g ask` logs who asked which question about what, with which model, and
whether data left the machine; never the prompt or the answer. The console
writes the same record to its audit log (`console-audit.log` next to its
settings), since it cannot log over the screen.
