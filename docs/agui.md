# AG-UI event stream (`k8g agui-serve`)

An agent UI shows a run while it runs. `k8g agui-serve` serves K8G's
read-only work as an [Agent User Interaction
Protocol](https://docs.ag-ui.com) event stream, so a UI can render the
collection, the analysis and the result as they happen instead of waiting
for a report.

## What it is, and what it is not

It streams the deterministic engine: one collection, one analysis, the
findings. No model is involved, there is no write path to the cluster, and
the request cannot ask for anything outside a closed set. It is not a chat
endpoint: the server interprets nothing.

## The contract

A client POSTs `RunAgentInput` as JSON to `/agui` with
`Accept: text/event-stream` and `Authorization: Bearer <token>`, and reads
`data:` lines, each one an AG-UI event keyed by `type`.

The last `user` message selects the work, matched exactly after trimming
and lowercasing:

| Message | Streams |
|---|---|
| `scan` | the findings of the served namespace, one per `TextMessageContent` |
| `incidents` | the same report grouped by owning workload |
| `coverage` | what the collection read and what it could not, with the reason |
| `changes` | per failing workload, its first failure signal, the changes that preceded it and the ones that followed it |

A request is one word and takes no argument: a request with a target would
have to be parsed, and parsing is what this server does not do.

`changes` reports timing, never cause. A change listed after the first
failure signal cannot explain that failure — the workload was already
failing when it landed — and the line says so.

Anything else ends the run with `RunError` and a reason.

A successful run emits, in order:

```
RunStarted
StepStarted  stepName=collect
StepFinished stepName=collect
StepStarted  stepName=analyze
StepFinished stepName=analyze
TextMessageStart
TextMessageContent   (one per line of the answer)
TextMessageEnd
RunFinished
```

Every event carries the run's `threadId` and `runId`. A refusal is itself a
run: it emits `RunStarted` and then `RunError`, which is what a UI expects,
rather than an HTTP error in the middle of a stream. Authentication,
routing and body problems are refused before any stream begins, with the
usual status codes (401, 404, 405, 400, 413). The body is one JSON value
with every key once, `threadId` and `runId` at most 256 bytes each, at
most 64 messages and 1 MiB. One run collects at a time; a valid input that
finds it busy for 5 seconds gets 429 with `Retry-After`, and the slot is
taken only once the whole input has been read and checked, so a client
still sending its body never holds it.

Event names follow the current AG-UI documentation (`RunStarted`,
`StepStarted`, …). An older revision of the protocol spelled them
`RUN_STARTED`; this server speaks the current spelling.

## Running it

```bash
k8g agui-token --file ~/.config/k8g-tokens/agui.token
k8g agui-serve -n shop --token-file ~/.config/k8g-tokens/agui.token

curl -N http://127.0.0.1:8100/agui \
  -H "Authorization: Bearer $(jq -r .token ~/.config/k8g-tokens/agui.token)" \
  -H 'Content-Type: application/json' -H 'Accept: text/event-stream' \
  -d '{"threadId":"t1","runId":"r1","messages":[{"id":"m1","role":"user","content":"scan"}],"tools":[],"context":[],"forwardedProps":null}'
```

The listener is loopback unless `--allow-nonloopback-bind` is set; then
only the token protects it, so limit who can reach it with a NetworkPolicy
or a mesh, and keep the token off the wire: serve TLS with
`--tls-cert-file` and `--tls-key-file` (mutual TLS with
`--tls-client-ca-file`), as `a2a-serve` and `metrics-serve` do, or declare
plain HTTP with `--allow-plaintext-listen` when a mesh sidecar or a
TLS-terminating proxy encrypts it.

`scripts/agui-e2e.py` exercises this contract with a plain client against
a real server on the kind lab.
