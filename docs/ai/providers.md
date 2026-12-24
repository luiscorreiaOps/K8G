# Model providers

K8G's advisory model and embedding server can be a local server, an
on-premises gateway, or a hosted provider. A hosted provider makes every AI
feature available from a workstation even when the cluster runs no model:
`investigate --adaptive --llm choice`, `--anomaly-ai-explain`, `models test`,
`ai eval`, `docs index/search/eval`, `serve` and `mcp`.

The model stays advisory with any provider. It picks among fixed read-only
queries or writes a sanitized note marked as unverified. It never decides
severity, findings or remediation, and it never receives cluster credentials.

## Providers

`k8g models list` prints this table.

| `--model-provider` | Wire format | Endpoint | Key header | Embeddings |
|---|---|---|---|---|
| *(none)* | OpenAI-compatible `/v1/chat/completions` | `--model-endpoint` origin, loopback (or on-premises with `--model-allow-nonloopback`) | none | yes |
| `openai` | OpenAI Chat Completions | `https://api.openai.com/v1` | `Authorization: Bearer` | yes |
| `anthropic` | [Messages API](https://platform.claude.com/docs/en/api/overview) | `https://api.anthropic.com` | `x-api-key`, `anthropic-version: 2023-06-01` | no |
| `azure-openai` | [Azure OpenAI v1 API](https://learn.microsoft.com/en-us/azure/ai-foundry/openai/api-version-lifecycle) (`/openai/v1/...`, deployment name as `model`), or deployment URLs with `--model-api-version` | `--model-endpoint https://{resource}.openai.azure.com` | `api-key` | yes |
| `bedrock` | [Converse API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_Converse.html) with a [Bedrock API key](https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys-use.html) | `https://bedrock-runtime.{region}.amazonaws.com` (`--model-region`) | `Authorization: Bearer` | no |
| `gemini` | [Gemini OpenAI compatibility](https://aistudio.google.com/docs/openai) | `https://generativelanguage.googleapis.com/v1beta/openai` | `Authorization: Bearer` | yes |
| `openrouter` | OpenAI-compatible | `https://openrouter.ai/api/v1` | `Authorization: Bearer` | yes |
| `groq` | OpenAI-compatible | `https://api.groq.com/openai/v1` | `Authorization: Bearer` | no |
| `mistral` | OpenAI-compatible | `https://api.mistral.ai/v1` | `Authorization: Bearer` | yes |
| `openai-compatible` | OpenAI-compatible under the endpoint's base path | `--model-endpoint` (LiteLLM, vLLM, Together, ...) | optional `Authorization: Bearer` | yes |

A preset allowlists only its own host: the canonical host in the table, the
Bedrock runtime host of `--model-region`, or an Azure resource host
(`{resource}.openai.azure.com`, `.cognitiveservices.azure.com`,
`.services.ai.azure.com`), on port 443. Any other `--model-endpoint` given with
a preset, such as a gateway or proxy, must also be named with
`--model-allowed-host`.

Wire details:

- OpenAI and Azure requests use `max_completion_tokens`. Other
  OpenAI-compatible providers use `max_tokens`.
- `temperature: 0` is sent unless `--model-reasoning-effort` is set, because
  reasoning models reject a custom temperature. It is never sent to Anthropic or
  Bedrock.
- The vLLM-only `chat_template_kwargs` field is sent only to the default local
  client.
- Anthropic and Bedrock have no embeddings endpoint. For `docs`, or the
  `embedding` block of a profile, use an embedding-capable provider or a local
  server.

## Credentials

A key comes from one of two places:

- `--model-api-key-file FILE`: a regular file with no group or other access
  (`chmod 600`), at most 4 KiB. Trailing whitespace is trimmed.
- `--model-api-key-env NAME`: the name of an environment variable.

There is no flag that takes the key itself. The key is printable ASCII with no
spaces, so it cannot inject headers.

The key never appears in logs, errors, telemetry, reports, the response cache
key, datasets, the egress preview or the audit log. Every error string that
could contain it is redacted. Provider error bodies are never shown; you get
`model provider returned HTTP 401 (authentication failed; check the API key)`
and similar messages.

Embedding flags mirror the chat flags: `--embedding-provider`,
`--embedding-api-key-file`, `--embedding-api-key-env`,
`--embedding-allow-external`, `--embedding-region`, `--embedding-api-version`
and `--embedding-timeout`.

## Examples

```bash
# Gemini
export GEMINI_API_KEY=...            # from your shell or a secret manager
k8g models test --model-provider gemini --model gemini-3.5-flash-lite \
  --model-api-key-env GEMINI_API_KEY --model-allow-external

# Anthropic, key in a private file
k8g investigate deployment/checkout -n shop --adaptive --llm choice \
  --model-provider anthropic --model claude-haiku-5-5 \
  --model-api-key-file ~/.config/k8g/anthropic.key --model-allow-external

# Azure OpenAI (v1 API; the model is your deployment name)
k8g models test --model-provider azure-openai \
  --model-endpoint https://contoso.openai.azure.com --model gpt-4o-mini \
  --model-api-key-env AZURE_OPENAI_API_KEY --model-allow-external

# Bedrock with an API key (AWS_BEARER_TOKEN_BEDROCK)
k8g models test --model-provider bedrock --model-region us-east-1 \
  --model us.anthropic.claude-haiku-4-5-20251001-v1:0 \
  --model-api-key-env AWS_BEARER_TOKEN_BEDROCK --model-allow-external

# Hosted chat, local embeddings for runbook retrieval
k8g investigate deployment/checkout --adaptive --llm choice --active-context \
  --db incidents.db \
  --model-provider openai --model gpt-5-mini --model-api-key-env OPENAI_API_KEY \
  --model-allow-external \
  --embedding-endpoint http://127.0.0.1:11434 --embedding-model bge-m3 \
  --runbooks-path runbooks/
```

## Profiles file

`--model-config FILE` replaces the connection flags with named profiles. The
file must be strict JSON (unknown fields rejected), a regular file with
`chmod 600`, at most 64 KiB, and valid against
[`schemas/models-config.v1alpha1.json`](../../schemas/models-config.v1alpha1.json).
The reviewed example is
[`testdata/models-config.json`](../../testdata/models-config.json).

```json
{
  "apiVersion": "k8g.models/v1",
  "kind": "ModelProfiles",
  "defaultProfile": "gemini",
  "profiles": [
    {"name": "gemini", "provider": "gemini", "model": "gemini-3.5-flash-lite",
     "apiKeyEnv": "GEMINI_API_KEY", "allowExternal": true,
     "limits": {"rate": 20, "rateWindow": "1m"},
     "embedding": {"model": "gemini-embedding-001"}},
    {"name": "local", "endpoint": "http://127.0.0.1:11434", "model": "qwen3:4b"}
  ]
}
```

- `--model-profile-name NAME` selects profiles. It is repeatable, and two or
  more are routed by `tier` like `--model-profile`. Without it,
  `defaultProfile` is used.
- `k8g models list --model-config FILE` shows where each profile connects and
  where its key comes from. It never resolves keys.
- `k8g ai eval --model-config FILE --model-profile-name gemini
  --baseline-profile-name local` compares two providers on the same dataset.
- An `embedding` block without `provider` and `endpoint` inherits the profile's
  connection. `docs index/search/eval` use it.
- A profile file is exclusive with the connection flags.
- `allowExternal` in a profile is the same consent as `--model-allow-external`.

## Limits

Hosted profiles get these Router budgets unless you set the `--model-*-limit`
flags or a profile's `limits`:

| Budget | Default for a hosted profile |
|---|---|
| Requests | 20 per minute |
| Tokens (provider-reported) | 200,000 per hour |
| Model time | 10 minutes per hour |
| Tier | 2 (handles every choice size) |

Per request:

- A chat response over 8 KiB is refused, as is an embedding batch response over
  its budget.
- A request times out after `--model-timeout` (default 15 s, 1 s to 2 min;
  `--embedding-timeout` for embeddings, default 10 s per query and 30 s per
  indexing batch). `ai eval` and `models test` take `--timeout` instead, with
  the same default and range. A `--model-config` profile's `timeout` (also
  1 s to 2 min) applies unless the flag is set explicitly. Raise it for a
  local server that loads a 7B+ model on its first request. An error names
  the limit that fired: the request timeout, the run's deadline, a refused
  connection, DNS, TLS or a redirect.
- `investigate --timeout` (default 30 s, at most 10 min) bounds the whole
  run, model calls included: raise it together with `--model-timeout`.
  `investigate` warns when `--model-timeout` is not shorter than `--timeout`.
- Requests use no proxy and never follow redirects.
- Rate limits (HTTP 429, and 529 from Anthropic) and 500/502/503/504 are retried
  at most twice with exponential backoff from 500 ms. `Retry-After` is honoured
  up to 5 s; a longer wait fails the request. `x-should-retry: false` stops
  retries.
- Other errors are not retried.
- With `--model-max-consecutive-failures`, the circuit breaker logs once when
  it opens (and for how long, `--model-circuit-cooldown`) and once when it
  closes. Egress refusals are warned once per kind per minute; each attempt
  is logged at debug level and recorded in the audit file.

The response cache key includes the provider, the host and the model, never the
key.

## Data protection

An SRE who points K8G at a hosted model should not leak data by accident. Every
chat and embedding request to a non-loopback endpoint passes through one guard
in `internal/llm/local` (`EgressGuard`): a hosted provider
(`--model-allow-external`) and an on-premises host (`--model-allow-nonloopback`)
alike. The guard sits between the prompt builder and the HTTP client, so no code
path reaches a non-loopback endpoint without it, and such an endpoint without
the guard is refused. Only a literal loopback endpoint (`127.0.0.1`, `::1`)
skips it, and its requests are unchanged.

Whether a host is "really" on-premises is not something K8G can know, so it
does not rely on a list of hosted hostnames for safety. Naming a well-known
hosted API under the on-premises flags still fails with a hint to use
`--model-allow-external`, but any other host gets the same pseudonymization,
DLP, deny-list, dry run, audit and egress policy as a hosted provider. With
the original client (no `--model-provider`) the wire format stays the same,
including `chat_template_kwargs`. Use `--model-send-identifiers` if an
on-premises model must see real names.

### 1. Consent and safe defaults

- **Consent.** A hosted provider needs `--model-allow-external`, or
  `allowExternal: true` in the profile. Without it the command exits 2 and names
  the host. The first request of each task logs a WARN naming the provider, the
  host and what that task sends.
- **Pseudonymization is on by default.** Namespace and resource names are
  replaced with per-process HMAC pseudonyms (`ns-…`, `id-…`) before sending.
  The mapping key is random per process and never leaves the machine. Rule IDs,
  kinds and counts stay readable. Only the parts of a prompt that carry cluster
  data are pseudonymized: the Explain finding (resource and explanation) and
  the JSON context blocks of a Choose prompt, and every embedding input. The
  fixed template and knowledge pack text is never rewritten, so a namespace
  `default` or a Service named `events` or `status` cannot change the query
  names the model chooses between. Any prompt K8G does not recognise is
  pseudonymized whole. When the model's Explain note mentions a
  pseudonym, it is mapped back locally before you see it.
  `--model-send-identifiers` turns this off and logs a WARN. A policy with
  `requirePseudonymize` refuses that flag.
- **The pseudonym table fails closed.** One process records at most 8,192
  distinct names. If a long-running `serve` or `watch` registers more, every
  later model request that leaves the machine is refused and logged instead of
  being sent with the extra names in clear; restart K8G to reset the table.

What each task sends:

| Task | Content |
|---|---|
| `choose` | Rule IDs, knowledge pack notes and candidate query names with observation counts. With `--active-context`: kinds and (pseudonymized) names of the topology neighbourhood, status counters, runbook snippets and similar-incident digests, including an operator's unverified resolution note (no actor). |
| `explain` | The anomaly finding's rule ID, the (pseudonymized) resource and its statistical explanation, plus knowledge pack notes. |
| `embed` | Runbook chunks chosen for indexing, and retrieval queries. |
| `ask` | One [fixed question](ask.md) and one item's data: its (pseudonymized) facts, up to twelve evidence excerpts, timeline, hypotheses, related findings and knowledge pack notes, under 5 KiB. |

Secrets, environment variables, log text, Event messages and manifests are
never collected, so they are never sent.

### 2. Outbound DLP

Every outbound text is scanned after pseudonymization. The scanner looks for:

- whole private key blocks (PEM, through the END line)
- credentials in URLs (`scheme://user:pw@host`, `scheme://:pw@host`); the
  scheme and host stay
- provider API keys (`sk-…`, `sk_live_…`, `rk_live_…`, `whsec_…`, `AIza…`,
  `ghp_…`, `gho_…`, `ghu_…`, `ghs_…`, `ghr_…`, `github_pat_…`, `xox…`,
  `xapp-…`, `glpat-…`, Grafana `glsa_…`)
- AWS access key IDs (`AKIA…`, `ASIA…`, `ABIA…`, `ACCA…`)
- JWTs
- `Authorization` header values: `Bearer`, `Basic` and other schemes; the
  scheme name stays
- key/value assignments whose key ends in password, passwd, passphrase, pwd,
  secret, token, credential(s), a delimited `_pass`, or a secret kind of key
  (`api_key`, `access_key`, `private_key`, `client_key`, …)
  (`MYSQL_ROOT_PASSWORD=…`, `aws_secret_access_key = …`, JSON
  `"password": "…"`, `--password …`); the key name stays and only the value
  is replaced. Object and array values, booleans, null, file paths and
  `${VAR}` references are left as they are, so JSON log lines stay valid
- e-mail addresses
- IPv4 addresses

In `redact` mode (the default), matches become `[redacted:<category>]` and a
WARN gives counts by category. In `block` mode the request is refused before
anything is sent. The scan is pattern-based: it reduces accidents and is not a
complete secret detector.

### 3. Organization policy

The policy applies to every non-loopback endpoint, hosted or on-premises.
`/etc/k8g/model-egress-policy.json` is loaded automatically when it exists. It
must be root-owned and not writable by group or others. `--model-egress-policy
FILE` adds another file. The policy is strict JSON valid against
[`schemas/models-egress-policy.v1alpha1.json`](../../schemas/models-egress-policy.v1alpha1.json).
The example is [`testdata/models-egress-policy.json`](../../testdata/models-egress-policy.json).

```json
{
  "apiVersion": "k8g.models/v1",
  "kind": "ModelEgressPolicy",
  "allowExternal": true,
  "allowedProviders": ["anthropic", "azure-openai"],
  "allowedHosts": ["api.anthropic.com", "contoso.openai.azure.com"],
  "requirePseudonymize": true,
  "dlpMode": "block",
  "deniedNamespaces": ["kube-system", "payments-*", "*-pci"],
  "maxRequestBytes": 131072,
  "maxRunBytes": 8388608
}
```

What the fields decide:

- `allowExternal: false` refuses every hosted provider. Any other non-loopback
  endpoint is refused too, unless the policy's own `allowedHosts` names its
  host, so declaring a hosted API "on-premises" with
  `--model-allow-nonloopback` cannot bypass it. To allow only your own
  gateway, set `allowExternal: false` and list the gateway in `allowedHosts`.
- `allowedHosts`, when set, is the only set of non-loopback hosts any
  connection may use. An entry without a port matches any port; with a port
  (`llm.internal:8443`) it must match exactly, 443 being the default.
- `allowedProviders`, when set, applies to every non-loopback connection. The
  original client and `--model-provider openai-compatible` count as
  `openai-compatible`.

How policy files combine:

- Every file is merged with the built-in defaults, and the most restrictive
  value wins. Allowlists are intersected, `allowExternal: false` anywhere blocks
  hosted calls, `block` beats `redact`, and the smallest byte limit applies. A
  user file therefore cannot widen the system file.
- Policies fail closed. A named file that is missing, unreadable or invalid, or
  a system file with unsafe ownership, stops the command.

`deniedNamespaces` uses `path.Match` globs:

- `investigate` against a denied namespace exits 2 before any request.
- Topology, incident and retrieval context about denied namespaces is dropped
  from prompts.
- A request that still mentions a denied namespace is refused.

The built-in byte limits are 256 KiB per request and 32 MiB per run. Every
attempt counts against the run limit, retries included, and a retry that would
exceed it is not sent.

### 4. Preview and dry run

- `k8g models egress-preview [--task all|choose|explain|embed]` builds
  representative requests from synthetic data, with your connection flags or
  profile. It prints them exactly as they would be sent (after pseudonymization
  and DLP, with the key header shown as `[REDACTED]`) and sends nothing.
- `--model-egress-dry-run` does the same for a real command. Every request to
  a non-loopback endpoint is printed to stderr instead of being sent. The
  command continues down its deterministic path, so you can see what an
  investigation would send.

### 5. Audit

`--model-egress-audit FILE` appends one JSON line each time a request is sent,
so a request retried after a rate limit has one line per attempt. The file
is created `0600`. It is opened without following a symlink, and refused unless
the opened file is a regular file with mode `0600` owned by the current user.
Each line holds:

- time
- provider
- host
- model
- task
- attempt (1 for the first send, 2 and 3 for retries)
- request bytes
- SHA-256 of the body
- DLP counts
- whether the request was pseudonymized
- HTTP status
- outcome

The payload and the key are never written. Each attempt also logs one INFO line
with the same fields.

### 6. Doctor

`k8g doctor` reports the egress posture: the policy sources, whether hosted
providers are allowed and configured (from `--model-config`), pseudonymization,
the DLP mode, denied namespaces, limits and audit.

- It fails on contradictions: `--model-send-identifiers` under
  `requirePseudonymize`, or a hosted profile under a blocking policy.
- It warns on risky combinations: names sent in clear, no audit file, no policy
  file, or DLP in redact mode for a hosted profile.

## Metrics

With `--otel-endpoint`, K8G exports two advisor counters over OTLP next to
its other self-metrics (`k8g.runs`, `k8g.investigate.runs`,
`k8g.protocol.tool_calls`, ...). A collector can expose them to Prometheus as
`k8g_advisor_calls_total` and `k8g_advisor_tokens_total`.

| Metric | Attributes | Counts |
| --- | --- | --- |
| `k8g.advisor.calls` | `task`, `profile`, `outcome` | One logical advisor call (cache hits included) |
| `k8g.advisor.tokens` | `direction` (`input`, `output`) | Tokens the backend reported; nothing when it reported no usage |

- `task` is `choose` (investigation step choice) or `explain` (anomaly note).
- `profile` is the configured profile that took the call: `primary` for
  `--model`, the `--model-profile` or `--model-config` profile name, `none`
  when no profile was reached, and `other` for a name outside
  `[A-Za-z0-9._-]` or over 64 bytes.
- `outcome` is one of:
  - `selected`: the answer was used (a valid choice, or a note that passed
    sanitizing and the grounding check);
  - `abstain`: the model answered `ABSTAIN`;
  - `invalid`: the model answered unusably (a label it was not offered,
    unparsable output, an empty note, or a note dropped by the grounding
    check);
  - `error`: transport, envelope, budget or other failures;
  - `circuit_open`: skipped while the circuit breaker was open (with several
    profiles, when every one of them was open);
  - `egress_refused`: the egress guard refused or held back the request
    (policy, DLP block, byte budgets, dry run).

Model names, namespaces and resources are never attributes.

## Provider notes

- **Gemini.** Use bare model IDs (`gemini-3.5-flash-lite`, not
  `models/...`). Google retires models for new keys (an HTTP 404 naming a
  replacement). Run `k8g models test` after changing models. Embeddings work
  through `/embeddings` with `gemini-embedding-001` (3072 dimensions).
  `reasoning_effort: none` disables thinking only on 2.5-series models.
- **OpenAI reasoning models** reject `temperature`. Set
  `--model-reasoning-effort` (`none`, `minimal`, `low`, `medium` or `high`),
  which also omits it.
- **Azure.** Without `--model-api-version` the v1 API is used and the model
  is the deployment name. With it, the request goes to
  `/openai/deployments/{model}/...?api-version=...`.
- **Bedrock.** Model IDs and inference-profile ARNs are accepted and escaped
  as one path segment. SigV4 is not supported; use a Bedrock API key.
- **Reasoning models on local servers** (qwen3, DeepSeek-R1 distills).
  Requests ask for `enable_thinking: false`, which vLLM and SGLang honour.
  Ollama ignores it, so when an answer comes back empty, cut at `max_tokens`,
  with reasoning text, K8G retries once with `reasoning_effort: none` (which
  Ollama honours) and logs a warning. Inline `<think>...</think>` blocks
  are removed before the answer is parsed. A non-reasoning model is still
  the better choice: each retry costs a second request.
