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

## Terminal AI CLIs

If you already pay for an AI subscription and have its command-line tool
installed and signed in (Claude Code, the Codex CLI), K8G can answer its
fixed questions through that tool instead of an API key. K8G runs the CLI
as you, once per question, the way the CLI is meant to be scripted. It
never reads the CLI's credential files or tokens and never calls an API
with them.

**The AI is limited to what K8G sends it and to its sandbox.** It gets the
same pseudonymized, DLP-scanned data block an HTTP provider gets, on
stdin. It runs inside an operating system sandbox that shows it nothing
else of your machine: no kubeconfig, no SSH or cloud credentials, no
other configuration, no projects, no K8G store and none of K8G's
environment. Its answer goes through the same validation as every other
model's answer, and nothing it says is ever run.

Usage counts against your subscription's limits, like any other use of
the CLI.

### Setup

```sh
# Claude Code, signed in with `claude` once
k8g ask finding/explain demo/pod/web --rule pod.crash-loop \
  --model-cli claude-code --model-allow-external

# Codex CLI, signed in with `codex login`
k8g ask incident/summary shop/deployment/checkout \
  --model-cli codex --model-allow-external

# See exactly what would be run and sent, without running it
k8g models egress-preview --model-cli claude-code --model-allow-external --task choose
```

| Flag | Meaning |
|---|---|
| `--model-cli NAME` | a preset (`claude-code`, `codex`) or a name from `ai.cli` of `--config` |
| `--model-cli-path PATH` | the program's absolute path, instead of finding it on `PATH` |
| `--model-cli-sandbox MODE` | `auto` (default: bubblewrap with Landlock's network rules, else Landlock, else refuse), `bwrap`, `bwrap-shared-net`, `landlock`, or `off` |
| `--model` | optional; the CLI's own default model without it |
| `--model-allow-external` | required consent: the CLI sends the question to its own service |
| `--model-timeout` | per question; 90s by default for a CLI (it starts a runtime first) |

`--model-cli` works with `ask`, `investigate --llm choice`, `serve`, the
console, `models test` and `models egress-preview`. It cannot be combined
with `--model-endpoint`, `--model-provider` or `--model-config`. `ai eval`
and `learn` refuse it, so they never spend your subscription.

In `--config`, `ai.cli` declares several CLIs by name and a default:

```json
{
  "ai": {
    "cli": {
      "default": "claude",
      "sandbox": "auto",
      "allowExternal": true,
      "clis": [
        {"name": "claude", "preset": "claude-code"},
        {"name": "codex", "preset": "codex", "path": "/opt/codex/bin/codex"},
        {"name": "my-cli", "argv": ["/opt/my-cli/bin/my-cli", "--print", "--model", "{model}"],
         "host": "api.example.com", "configPaths": [".my-cli"], "readOnlyPaths": ["/opt/my-cli"]}
      ]
    }
  }
}
```

`"default": "off"` declares that no terminal AI CLI runs on this machine,
and `"allowExternal": false` refuses consent. A flag and `--config` that
both declare the same choice (the CLI, its model or path, the sandbox, the
consent) must agree: a difference stops the command and names both. A
`--config` that selects a CLI conflicts with model flags that name another
model.

In the console, Preferences has **Terminal AI CLI** (`ai.cli`), listing the
presets whose program is on `PATH`. It stores the preset name only, never
a path or an argv, and needs `ai.allow-external` on. A custom argv can only
be declared in `--config`. The Preferences choice is checked against `ai.cli`
of `--config` and the `--model-cli-path` and `--model-cli-sandbox` flags
exactly as `--model-cli` is: a value they declare differently (another
default, `"default": "off"`, `"allowExternal": false`, another sandbox) is
an error shown on the Preferences screen, never a silent override.

A terminal AI CLI runs only on a workstation. K8G refuses it inside a
cluster (`KUBERNETES_SERVICE_HOST` or a service account token present), and
the Helm chart has no setting for it.

### Presets

Each flag was checked with the CLI's own `--help` (and for codex, that
`codex -a never exec --sandbox read-only ... --help` parses) on Claude Code
2.1.358 and codex-cli 0.179.0. The data never goes in argv, which other
local users can read with `ps`: it goes on stdin. Each run gets a fresh,
empty working directory that K8G removes afterwards, so no project
instructions or settings are found.

| Preset | Program | argv K8G passes | Answer |
|---|---|---|---|
| `claude-code` | `claude` | `-p --output-format json --tools "" --strict-mcp-config --setting-sources "" --no-session-persistence --disable-slash-commands --no-chrome --system-prompt <K8G's fixed system prompt> [--model M]` | `result` of the JSON envelope, only when `subtype` is `success` |
| `codex` | `codex` | `-a never exec --sandbox read-only --skip-git-repo-check --ephemeral --ignore-user-config --ignore-rules --color never -o <work dir>/answer.txt [-m M] -` | the last message file; system prompt and data on stdin |

What each flag does:

- `claude-code`: `-p` answers once and exits; `--tools ""` removes every
  built-in tool, so it can read no file and run no command; `--strict-mcp-config`
  with no `--mcp-config` loads no MCP server; `--setting-sources ""` loads
  no user, project or local settings (and so no hooks); `--no-session-persistence`
  saves nothing; `--disable-slash-commands` turns skills and commands off;
  `--no-chrome` turns its browser integration off;
  `--system-prompt` replaces the coding-agent prompt with K8G's.
  `--bare` is not used: it ignores the subscription sign-in and reads only
  an API key.
- `codex`: `-a never` never waits for approval; `exec` runs once;
  `--sandbox read-only` keeps its shell commands read-only;
  `--ignore-user-config` skips `config.toml` (its MCP servers, profiles and
  hooks; sign-in still works); `--ignore-rules` skips execpolicy rules;
  `--ephemeral` saves no session; `-o` writes the answer to a file in the
  work directory. Codex is an agent: its tools stay available, which is
  why it runs only inside K8G's sandbox.

| Preset | Tools | May run with the sandbox off | What it can reach |
|---|---|---|---|
| `claude-code` | none | yes, if you declare `off` | K8G's data block; its own service |
| `codex` | shell, read-only | no | K8G's data block, the empty work directory, its install tree and `~/.codex`; its own service |

Not shipped as presets, and why:

- **Gemini CLI** (`gemini`): `--approval-mode plan` still lets it read
  files, and denying every tool needs a policy file whose format its
  `--help` does not document. Use the `gemini` HTTP preset with an API key,
  or a custom argv in `--config` (it then runs only inside the sandbox).
- **Antigravity CLI** (`agy`): `--mode plan` and `--sandbox` exist, but no
  flag removes its tools, and its `--settings` keys, its JSON output and
  whether print mode reads the prompt from stdin are not documented in
  `--help`.
- **opencode** (`opencode run`): no flag disables its tools; it needs an
  agent configuration that `--help` does not describe.
- **DeepSeek** has no CLI here. Use its API with the `openai-compatible`
  provider (`--model-endpoint https://api.deepseek.com --model deepseek-chat
  --model-api-key-env DEEPSEEK_API_KEY --model-allow-external
  --model-allowed-host api.deepseek.com`), or a DeepSeek model in a local
  Ollama (`--model-endpoint http://127.0.0.1:11434 --model deepseek-r1:8b`),
  where nothing leaves the machine. A future DeepSeek CLI can use a custom
  argv.

### The sandbox

`auto` uses [bubblewrap](https://github.com/containers/bubblewrap) when
`/usr/bin/bwrap` or `/bin/bwrap` exists (never one found on `PATH`) and the
kernel's Landlock has ABI 6:

- `--unshare-all --share-net`: new mount, PID, IPC, UTS, user and cgroup
  namespaces; only the network is shared, to reach the CLI's service;
- inside it, K8G's Landlock helper (below) starts the CLI under Landlock's
  network and scope rules: TCP connections only to port 443, nothing may
  listen, and no abstract unix socket (an X11 display, a session bus) or
  signal outside the sandbox;
- `--die-with-parent --new-session --cap-drop ALL --clearenv`;
- a fresh root holding only: `/usr` and the `/bin`, `/lib*` links,
  read-only; from `/etc` only `resolv.conf`, `hosts`, `nsswitch.conf`,
  `host.conf`, `gai.conf`, `passwd`, `group`, `localtime`, `ssl`, `pki`,
  `ca-certificates`, `crypto-policies`, `ld.so.*` and `alternatives`,
  read-only; a new `/proc`, a minimal `/dev`, a tmpfs `/tmp`;
- a tmpfs home with only the CLI's own sign-in paths mounted read-write
  (`~/.claude` and `~/.claude.json`, or `~/.codex`), so a sign-in can
  refresh;
- the CLI's install tree read-only: an npm CLI's own package directory
  (`node_modules/NAME` or `node_modules/@SCOPE/NAME`) and node's own tree
  when node is outside `/usr` (the directory above its `bin`, or node
  alone when that is a shared directory such as `~/.local`), any other
  program alone;
- the fresh work directory, read-write.

Never mounted: `~/.kube`, `~/.ssh`, `~/.aws`, `~/.config` (beyond a custom
CLI's own directory), project directories, the K8G store,
`/var/run/secrets`, `/run` (container runtime sockets, `/run/user`) and
`/var`.

`bwrap` is the same, and is refused when Landlock cannot add its rules.
`bwrap-shared-net`, only when you declare it, is bubblewrap alone, for a
kernel without Landlock ABI 6: the file system is isolated as above, but
the CLI reaches every port of the host network, loopback services and the
cloud metadata endpoint included, and its abstract unix sockets. `auto`
never picks it: with bubblewrap and an older Landlock it refuses and names
it.

Without bubblewrap, `auto` uses Landlock: K8G re-executes itself as a
small helper that restricts itself and then runs the CLI. The same paths
are allowed (reading and executing the system and install trees, writing
only the work directory and the sign-in paths). The CLI's `HOME` is a
private temporary directory holding only links to its sign-in paths, as
under bubblewrap; the real home stays unreadable. TCP connections go only to
port 443 and nothing may listen, named and abstract unix sockets and
signals to anything outside the sandbox are refused, and the helper kills
whatever the CLI leaves running. A kernel whose Landlock cannot restrict
named unix sockets, ports and signals is not used. Landlock cannot hide
`/proc`: the CLI can read the command line and status of your other
processes (never their environment, memory or open files, which Landlock's
ptrace scope refuses). Under bubblewrap `/proc` shows only the sandbox's
own processes.

With neither, or on macOS and Windows, a CLI is refused unless you declare
`--model-cli-sandbox off` (or `"sandbox": "off"`). Only a preset that
removes every tool (`claude-code`) may then run; `codex` and every custom
argv are refused. With the sandbox off, the program is the `claude` found
on `PATH` and its real path must be where Claude Code's own installers put
it (the npm package `@anthropic-ai/claude-code`, the native installer's
`~/.local/share/claude/versions`, or the Homebrew cask): `--model-cli-path`
and `path` in `--config` are refused, so no other program runs unsandboxed
under the preset's name.

Every run has a minimal environment: `PATH`, `HOME`, `LANG`, `TERM=dumb`,
`NO_COLOR`, `TMPDIR` (the work directory), `USER` and `LOGNAME`. KUBECONFIG,
cloud and API keys, `K8G_*` and everything else of K8G's environment stay
out.

Limits of the sandbox: TCP port 443 is open to every host, so a CLI with
tools could send what it was given (pseudonymized, DLP-scanned) or what it
can see (its own sign-in) to any HTTPS server, and reach a service that
listens on port 443 of the loopback address. Every other TCP port is
refused under `bwrap` and `landlock`, the cloud metadata endpoint
(`169.254.169.254:80`) included; UDP (DNS) is not limited. On a timeout or
a cancelled question, bubblewrap's PID namespace ends every process of the
run; under Landlock K8G asks the helper, which kills and reaps every
descendant, detached ones included, and kills the helper itself if it has
not finished within three seconds. A process the CLI detaches can survive
only if K8G and the helper are killed outright (`SIGKILL`) first.

### What leaves the machine

The CLI is a hosted provider. It needs the same consent, and the egress
guard applies exactly as for an HTTP provider: pseudonymized names, the DLP
scan (`redact` or `block`), the egress policy (`allowExternal: false`
blocks it; `allowedProviders` names it by its preset or custom name;
`allowedHosts` checks its declared host: `api.anthropic.com` for
`claude-code`, `chatgpt.com` for `codex`, `host` for a custom one), the
byte limits, the dry run and the audit (one line per run, with the exit
status as `status`). The CLI's own configuration decides where it really
sends.

### Robustness

- At most two copies of one CLI run at once; more questions wait.
- The timeout and a cancelled question kill the whole process group.
- Output above 256 KiB, an answer above 32 KiB, garbage instead of the
  expected envelope and a non-zero exit are errors.
- stderr is never shown raw: escape sequences and control characters are
  removed, secret-like values redacted, and at most 160 characters quoted.
- A missing program or a CLI that is not signed in says how to fix it (run
  `claude` once, or `codex login`).
- The log records who asked, the CLI, the sandbox mode, the exit status and
  the duration; never the prompt, the answer or stderr.

### Adding a CLI

A preset ships only when every flag that disables or limits its tools,
MCP servers, settings and session can be checked against its own `--help`.
Until then, declare it as a custom argv in `--config`: an argv array, never
a shell string, `argv[0]` absolute, `{model}` only as a whole element; the
prompt goes on stdin and its whole stdout is the answer. Name the service
it sends to in `host`, its sign-in paths in `configPaths`, and any extra
install path in `readOnlyPaths`. A custom CLI is always treated as able to
use tools, so it runs only inside the sandbox.

`configPaths` are mounted read-write, so they are an allowlist, relative
to your home: one entry at the top whose name starts with a dot
(`.my-cli`, `.my-cli.json`), `.config/NAME` or `.local/share/NAME`. Refused:
shell start-up and profile files (`.zshrc`, `.bashrc`, `.profile`, ...),
histories, credentials (`.ssh`, `.kube`, `.aws`, `.gnupg`, `.docker`,
keyrings, ...), K8G's state (`.cache/k8g`, `.config/k8g`), session and
service autostart (`.config/systemd`, `.config/autostart`, ...),
directories on `PATH` (`.local/bin`, `.npm-global`, ...), shared
directories and the home itself. A file must be `.json`, `.toml`, `.yaml`
or `.yml`. A path that is a symbolic link is resolved, the place it leads
to is checked by the same rules, and the resolved path is what is mounted.

`readOnlyPaths` are absolute and resolved too. Refused: `/etc` (so
`/etc/kubernetes`), `/root`, every home but in yours the CLI's own install
tree (a directory that holds `argv[0]`), `/var` (the kubelet's and
runtimes' state), `/run`, `/proc`, `/sys`, `/dev`, and roots as broad as
`/`, `/tmp`, `/opt` or `/usr`.

## Tool calling

`k8g ask` lets the model call K8G's read-only tools (see
[AI tools](ask.md#ai-tools)) where the wire format has tool calling:

| Provider | Tool calls |
|---|---|
| *(none)*, `openai`, `azure-openai`, `gemini`, `openrouter`, `groq`, `mistral`, `openai-compatible` | `tools` and `tool_calls`; the last round sends `tool_choice: "none"` |
| `anthropic` | `tools`, `tool_use` and `tool_result`; the last round sends `tool_choice: {"type": "none"}` |
| `bedrock` | Converse `toolConfig`, `toolUse` and `toolResult`; Converse has no "none" choice, so the last round's results tell the model to answer |
| `--model-cli` (terminal AI CLIs) | none yet: the question is asked once, without tools, and the answer says `AI TOOLS  not available` |

Every round is one request through the same egress guard, DLP, byte
limits, retries and audit as a single question. A server that answers
the first round with HTTP 400, 422 or 501 is taken as one that cannot
call tools: K8G asks once without them and says so. Ollama and vLLM
support tool calls for models whose chat template declares them; others
fall back. There is at most one round per call of the budget, plus one
for the answer; the results before that last round tell the model to
answer now. A model that still calls tools on the last round, with no
text, has no answer, and the question fails.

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
- **Structured output.** `--model-structured-output` (or `structuredOutput`
  in a profile) asks an OpenAI-compatible or Azure provider to answer as
  JSON matching the task's schema: the candidate labels plus `ABSTAIN` for a
  choice, one bounded note otherwise. K8G validates the answer against the
  same schema itself -- a provider's claim to have honoured strict mode is
  not evidence that it did -- and an answer that does not validate is an
  invalid answer, with the same deterministic fallback as any other. It
  never widens what the model may say. Any other provider rejects the
  setting rather than ignoring it.
- **Deep review.** `--model-deep-review` (or `deepReview`) spends one
  extra request after the tool rounds (retried like any other on a
  transient error), asking the model to correct anything the tool results
  it received do not support. The reviewed answer
  passes the same validation, its tokens are counted in the same question,
  and a review that fails, comes back empty or asks for more tools keeps the
  first answer. With no tool results there is nothing to check against, so
  it does nothing.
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
