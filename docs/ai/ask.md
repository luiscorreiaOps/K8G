# Focused AI questions

K8G can ask the configured model one question from a fixed list about one
item: a finding, an incident, an investigation, a workload, a selection
of resources or the coverage of a snapshot. It is not a chat. The questions are fixed, only that item's own
data is sent, and the answer is checked before you see it. K8G's rules and
gates decide; the model only explains.

```bash
k8g ask list                                                   # the questions
k8g ask finding/explain shop/pod/checkout-7d9f --rule pod.crash-loop \
  --model-endpoint http://127.0.0.1:11434 --model qwen2.5:7b
k8g ask incident/summary shop/deployment/checkout --file snapshot.json ...
k8g ask investigation/hypotheses shop/deployment/checkout ...
k8g ask coverage/gaps -o json ...
k8g ask workload/why-down shop/deployment/web                  # no model needed
k8g ask selection/correlation -n shop -l app=checkout --status failing \
  --with deployment/db ...
k8g why "meu app web caiu" -n shop                             # routed locally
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
| `slo/burn` | a declared SLO (`--sre-file` or `--config`) | why the error budget is burning |
| `sla/risk` | a declared SLA and a `--period` | why the SLA is at risk |
| `selection/correlation` | a selection and one other resource (the flags of `k8g select`, `--with`) | how the selection relates to it, from relations and timing |
| `workload/why-down` | a workload or one of its Pods | the most likely cause, the one resource it points to, alternatives and one read-only check |
| `workload/rightsize` | a workload (`ns/kind/name`, `--prometheus-endpoint`) | why these requests, limits and autoscaling, from the computed facts |

The first question of each kind is its default: the one `--ai-answers
auto` asks. A finding is named by its resource, with `--rule` when the
resource has several; an incident by its owning workload; an
investigation by its target, which is investigated first; the coverage
takes no target; a workload question reads its rightsizing over 14d
from `--prometheus-endpoint` and sends the computed report only; a case question takes an incident ID and the `--db`
file `k8g cases` reads (CLI only for now). A case is sent with its status,
response times and timeline; every person (actor, owner) is sent as
`person-1`, `person-2`, ..., in order of first appearance in the whole
timeline, never by name. Who recorded an event is never sent. Where a
note names a person who acted on the case or recorded an event, in any
case and script, by the full identity, the bare name without its `os:` or
`k8s:pod/<namespace>/` prefix, or an e-mail's part before `@`, the note
gets the label instead. Notes are free text: a name of someone who never
acted on the case is sent as written, so keep names out of notes. A model never
changes a case: only a `k8g cases` command does.

`slo/burn` and `sla/risk` evaluate the declaration first, with the flags
of `k8g slo status` and `k8g sla status` (`--sre-file`, `--prometheus-url`,
`--db`, `--at`), and send only the figures: attainment, budget, burn rates, alerts, coverage, downtime,
and the breached and pending cases. The PromQL is never sent; an SLA's
party is sent as `party-1` and its owner as `person-1`.

## Why is my app down? (`workload/why-down`)

The subject is the workload and its Pods, with counts by state,
restarts, Nodes, versions and the worst findings. It also holds the
investigation's ranked hypotheses with evidence, the change timeline,
how the failing Pods differ from the others, and how they relate to the
resources `correlate.Related` picks. Those are the Nodes they fail on,
the ConfigMaps, Secrets (by name) and PVCs they read, the Services that
select them, and Services of the namespace with no ready endpoint (a
dependency that may be down). See [Selecting and
correlating](../correlate.md). The subject also lists the resources an
answer may point to, as `Kind/namespace/name` (`Node/name` for a Node).

The model is asked for the most likely cause with citations, one
`Points to:` line, alternatives and one read-only check. Every resource
the answer names is checked against the subject's resources, written as
`Kind/namespace/name`, `namespace/Kind/name`, `Kind namespace/name`
(the kind spelled as Kubernetes spells it, `Deployment`, `ConfigMap`) or
`Node/name`. Those that match become `pointers`; a model outside this
machine names them by pseudonym, and the pseudonyms are restored first.
Any other resource is removed from the text, marked `[resource not in
the data removed]` and counted in `unknownResources`; only a
`namespace/Kind/name` or `Kind namespace/name` written exactly as in
the data sent (a Pod named in a relation, for example) is left as it
is, and it is not a pointer. When most of the resources an answer names
were not sent, the whole answer is refused.

Without a model, or with `ai.answers` off, K8G answers this question
itself (`deterministic: true`, model `k8g rules (no model)`). It gives
the top ranked hypothesis with its evidence ("Most likely"), or, when
nothing ranks, the most specific warning or critical finding ("Strongest
signal", never called the most likely cause). It adds the related
resources whose correlation holds (a change or failure before the Pods
failed, a Node all of them fail on, a denied NetworkPolicy path or a
dependency with no ready endpoint), the alternatives and one read-only
`kubectl` command. It points to the hypothesis's resource, else to a Pod
with that finding, else to the workload: a related resource is listed as
`Related:` and in `pointers` after the first, never as what the answer
points to. With `--language pt-BR` (or `ai.language`) its fixed words
are in Portuguese ("Aponta para:", "Verifique:"); explanations, rule
meanings and relation summaries stay as K8G writes them. This answer
states relations and timing, never proof of cause.

## Saying it in your words (`--text`, `k8g why`)

`k8g ask --text "meu app web caiu"` (or `k8g why meu app web caiu`)
routes the sentence locally to one question and one resource. Fixed
keyword lists in Portuguese and English pick the question. Accents and
case are ignored, as is one typo in a keyword of five letters or more:

| Words (examples) | Question |
|---|---|
| caiu, fora, parou, quebrou, falhando, erro, reiniciando, por que, pq, down, crash, failing, error, restart, why | `workload/why-down` |
| lento, lentidão, slow, latency, timeout | `investigation/hypotheses` (K8G collects no latency) |
| verificar, check, next step | `incident/next-check` |
| incidente, resumo, incident, summary, happening | `incident/summary` |
| cobertura, parcial, coverage, partial, missing | `coverage/gaps` |
| none of them | `workload/why-down`, and the reason says so |

The target is the workload or Pod whose name the sentence contains, with
space, `-`, `_`, `.` and `/` treated as the same separator. Matches rank
in this order: the exact name, then a name the sentence starts, then a
name it contains, then a name one typo away. A longer match wins over a
shorter one, a namespace named in the sentence breaks a tie, and
workloads come before Pods. When several resources match equally, or none
does, nothing is chosen: up to seven candidates are printed as ready
`k8g ask` commands (the unhealthy workloads when the sentence names
none), and the command exits 2.

Only the first 300 characters are read, with control characters and
terminal escapes removed. The sentence itself is never sent to a model,
written to a log or saved: the log records only the routed question and
target. The Go API is `ask.Route(text, ask.NewIndex(bundle, report))`,
which returns `ask.Routed{Question, Target, Candidates, Reason}`.

## Answer language

`--language en|pt-BR`, or `ai.language` in `--config`, adds one fixed
line to the instruction ("Answer in Brazilian Portuguese (pt-BR)...").
Nothing else changes. Any other value is an error, and a flag that
differs from the config file is an error, never an override.

## Adding a question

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
namespace is refused before anything is built. Every namespace counts:
each one of a scope list (`demo,payments`), of the coverage lists and of
the namespaces a list could not read, so a coverage question about a
scope that includes a denied namespace is refused, and every namespace
it names is sent as a pseudonym.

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
- every command is shown under RUN IT YOURSELF for you to run; K8G
  never runs one. A `kubectl` or `oc` command is marked `only reads the
  cluster: safe to run in your terminal` only when all of these hold,
  and `check it yourself before you run it` otherwise, with the reason
  (any doubt means it is not marked safe):
  - its verb is `get`, `describe`, `logs`, `top`, `events`, `explain`,
    `api-resources`, `api-versions`, `version`, `cluster-info`,
    `rollout history`, `rollout status` or `auth can-i`; plugins and
    other subcommands are not marked safe;
  - only known global flags come before the verb (`-n`, `--context`,
    ...), read as kubectl reads them, so `kubectl --context get debug
    node/x` is a `debug`; any other flag there leaves the verb in doubt;
  - it has no `;`, `|`, `&`, `>`, `<`, backtick, `$(`, `${` or line
    break, and nothing before it chains it (a pipe, `&&`, `;`, `$(`),
    runs it (`sudo`, `env`, `xargs`, ...) or sets a variable for it
    (`KUBECONFIG=...`);
  - it names `kubectl` or `oc`, not a path to a program;
  - it does not read Secrets or tokens with any verb (`describe secret`
    included), call the API with `--raw`, or run `cluster-info dump`;
  - it has no flag that changes the identity, server or files kubectl
    trusts: `--kubeconfig`, `--server`, `--token`, `--as`, client
    certificates and keys, `--insecure-skip-tls-verify`, `--cache-dir`,
    `--log-file`.

  `helm` commands are never endorsed. Nothing is ever run.

A refused answer is shown as refused, with the reason; `k8g ask` then
exits 1.

A flag the question does not use is refused before anything is read or
asked (exit 2), with the flag and what it is for; it is never ignored.
`--rule` is for finding questions; `--with` and the selection flags for
`selection/correlation`; `--sre-file`, `--prometheus-url`, `--header`,
`--header-file` and `--at` for SLO and SLA questions; `--period` for SLA
questions; `--prometheus-endpoint` and its header flags for
`workload/rightsize`; `--allow-plaintext-credentials` for those three;
`--file` for questions about a snapshot (not case, SLO or SLA); and
`--db` for case, SLO and SLA questions, or for the AI's case tools when
a model answers with tools on. `--text` takes none of the
question-specific flags: name the question to use them.

## AI tools

While it answers, the model may ask K8G to run its read-only tools, so it
can check a claim instead of guessing: the findings of another rule, the
neighbors of a workload, what the snapshot could not read. K8G decides
what runs. The list is closed (`k8g ask tools` prints it, `-o json` with
every argument's type, pattern and limits); each tool runs in-process on
the question's own snapshot, the knowledge pack or the `--db` file, and
never writes, runs a program, reads Secrets, tokens, kubeconfig or your
files, calls the cluster or the API, or starts a server or watch.

| Tool | Arguments | The same data from the CLI |
|---|---|---|
| `k8g_findings` | `target`, `rule`, `severity`, `namespace`, `limit` (1-40) | `k8g scan -n NS -o json` (`.findings`) |
| `k8g_investigate` | `target` (required) | `k8g investigate TARGET -n NS` |
| `k8g_explain_rule` | `rule` (required) | `k8g explain RULE` |
| `k8g_topology` | `target` (required), `depth` (1-2) | `k8g topology -n NS -o json` |
| `k8g_coverage` | none | `k8g scan -n NS -o json` (`.coverage`) |
| `k8g_incidents` | `target`, `limit` (1-20) | `k8g incidents -n NS -o json` |
| `k8g_cases` (`--db`) | `target`, `id`, `status`, `limit` (1-20) | `k8g cases list --db DB`, `k8g cases show --db DB --id ID` |
| `k8g_case_metrics` (`--db`) | `namespace`, `since` (`24h`, `7d`, `30d`, `90d`) | `k8g cases metrics --db DB --since 30d` |
| `k8g_doctor` | none | `k8g doctor` (its checks that need no cluster) |
| `k8g_knowledge` | `query` (required), `limit` (1-8) | `k8g explain`, then `k8g explain RULE` |
| `k8g_select` | `namespace`, `kind`, `status`, `owner`, `name`, `limit` (1-40) | `k8g select -n NS --status S -o json` |
| `k8g_correlate` | the `k8g_select` arguments and `with` (required) | `k8g correlate -n NS ... --with KIND/NAME -o json` |
| `k8g_why_down` | `target` (required) | `k8g ask workload/why-down TARGET` (K8G's own answer, no model) |

A target is `[namespace/]kind/name`. Case results never name people
(only whether a case has an owner) and never carry notes; selection
results name Secrets only by name, as `k8g correlate` does. SLO and SLA
status and rightsizing are not tools, because they query Prometheus and
a tool never leaves the question's own data; their names
(`k8g_slo_status`, `k8g_rightsize`) are reserved. Ask `slo/burn`,
`sla/risk` or `workload/rightsize` for them.

Every call is checked before it runs:

- the tool must be in the list and available for this question (the case
  tools need `--db`); arguments are strict JSON: unknown or repeated
  fields, wrong types, values outside their enum, range, length or
  character set are refused, and refused arguments are never logged;
- a namespace the egress policy denies is refused, in an argument or in
  a result (denied items are left out of lists, and the result says so);
- at most 6 calls per question (`--ai-tools-max-calls`, 1-12); an
  identical call by the same model is answered from the question's cache
  but still counts, and its bytes too (a model behind another egress
  guard never gets a cached result); 10 seconds per call and 45 seconds
  in all; each result is capped at 8 KiB (the list is cut, and says so)
  and 48 KiB in all;
- at most 24 refused calls per question are recorded and logged; after
  that every call is refused without running or a log line;
- a result is cleaned (control and bidirectional characters removed),
  wrapped as untrusted data between `<<<K8G-TOOL-DATA` and
  `K8G-TOOL-DATA>>>` and, for a model outside this machine, passes the
  same egress guard as the question: pseudonyms, DLP, the policy's byte
  limits and the egress audit. Arguments the model writes with
  pseudonyms are restored before the tool runs.

A refused or failed call returns its reason to the model, which may
answer without it. That text passes the egress guard like a result; for
a model outside this machine a reason that could carry cluster data (an
argument error, a tool's own error) is replaced by a fixed one, and the
detailed reason stays in the answer's list of calls, the log
(pseudonymized) and the egress audit file. A result that came back is
labelled `T1`, `T2`, ...; the answer may cite it as `[T1]` alongside
`[E1]`. A `T` label of a call that was refused, failed or never made, or
whose result went to another model (a profile the router failed over
from, or before the question was asked again without tools), counts as
a citation of evidence that was not sent. Cited tool results are listed
under CITED EVIDENCE with the call's tool and arguments.

The answer then shows `K8G RAN FOR THE AI`: each call with its label,
tool, arguments, outcome (`ok`, `refused` or `error`) and reason,
duration, bytes and the `k8g` command that shows the same data; `-o json`
has the same in `tools` (`off`, `offered` or `unavailable`),
`toolsReason` and `toolCalls`, every call that ran, also when tools
then became unavailable.

### Turning tools on and off

`--ai-tools on|off` (default `on`) and `ai.tools` in `--config` declare
it; `--ai-tools-max-calls N` and `ai.toolsMaxCalls` set the budget. A
flag that differs from the file is an error, never an override, and so
is a budget with tools off, wherever each is declared (`ai.tools: off`
with `ai.toolsMaxCalls`, or `--ai-tools off` with the file's budget).
With `off` the model is asked once, without tools, as before. Tools are
on by default because they only read what the question already holds,
through the same guard, bounded and logged, and they let the model check
its answer. The Helm chart has no setting: questions are asked from the
CLI and the console, not by the operator. The console offers the same
tools, one broker per question over its snapshot (see
[console](../console.md)); with the console's `--db` the case tools read
it too, opened read-only for each question and never created.

### Providers

Tools work with OpenAI-compatible servers (the default local client,
`openai`, `gemini`, `azure-openai`, `openrouter`, `groq`, `mistral`,
`openai-compatible`, Ollama, vLLM), `anthropic` and `bedrock`; see
[providers](providers.md#tool-calling). When the server refuses tool
definitions, or the model cannot call tools, K8G asks once without them,
and the answer says `AI TOOLS  not available: ...` with the reason.

### Terminal AI agents

Terminal AI CLIs (`--model-cli`) get no tools yet: the question is asked
once, without them, and the answer says `AI TOOLS  not available` (see
[providers](providers.md#tool-calling)). The broker has an MCP server
for them, on `127.0.0.1` at a random port with a random bearer token for
one question, serving only these tools, refusing a request without the
token, from a browser (`Origin`) or for another host name, but `k8g ask`
does not start it.

## Setting up a model

`k8g ask` and the console take the same model flags as `investigate`
(`--model-endpoint` and `--model`, `--model-provider`, `--model-config`;
see [providers](providers.md)). Without one, `ask` stops and says how to
set one up, except for `workload/why-down`, which K8G then answers
itself.

The console can also take its model from its Preferences screen (`p`), stored
in its own settings file; see [Console settings](../console.md#settings).
That file is read only by the console: `k8g ask` and every other command
ignore it.

`ai.answers` in `--config` (`on-demand`, `auto` or `off`) declares the
mode; `off` stops `k8g ask` and the console from sending anything
(`workload/why-down` still gets K8G's own answer). A
`--ai-answers` flag that differs from it is an error, never an override.

## Records

`k8g ask` logs who asked which question about what, with which model, and
whether data left the machine; never the prompt or the answer. The CLI
logs every tool call the model chose, one line each (up to the refused
call limit), with the call's number, the budget, the actor, the model,
the question, the target, the tool, its arguments and the reason of a
refusal or failure (as the model saw them, so pseudonyms for a model
outside this machine), the outcome, the duration and the bytes; never
the result:

```
AI tool call 1 (budget 6) by ana@laptop: model qwen2.5:7b (local, on this machine), question finding/explain about pod.crash-loop on Pod demo/crash: k8g_findings {"limit":20,"rule":"pod.crash-loop"} -> ok T1; 3ms, 441 bytes
```

With `--model-egress-audit`, each call is also a `tool-call` line in the
audit file: the arguments the model saw, and the real ones (that file
stays on this machine), the outcome, duration and bytes. The console
records each question in its audit log (`console-audit.log` next to its
settings), but asks without tools, so it has no tool calls to record.
