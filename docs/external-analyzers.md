# External analyzers

External analyzers add checks to K8G without changing or rebuilding it: a rule
about a proprietary CRD, an internal labeling convention or a platform policy
can live in its own program, in any language, maintained by the team that owns
the rule.

An external analyzer receives the evidence K8G already collected and minimized,
restricted to the resource kinds it declares, and returns findings about those
objects. K8G validates every finding before it reaches a report. External
findings are advisory: they never select a typed runbook, a remediation
operation or a model prompt.

External analyzers run in `scan`, `diagnose`, `investigate`, `replay`,
`incidents` and `watch`. The REST API, MCP, A2A, metrics and operator modes do
not run them.

## Protocol

The protocol is `k8g.analyzer.v1alpha1`, defined in
[`proto/k8g/analyzer/v1alpha1/analyzer.proto`](../proto/k8g/analyzer/v1alpha1/analyzer.proto).
It has three calls; the third is optional:

1. **Describe.** K8G sends only its protocol version. The analyzer answers with
   the protocol versions it speaks, its name, version, description, the
   resource kinds it wants (API group, optional version, kind; no wildcards,
   at most 32), optional plaintext label keys whose presence it wants to test,
   an optional lower cap on findings and optional capabilities: `routines`
   (the analyzer answers Routines) and `learned-pack` (it serves what K8G
   learned about the cluster, so `--learned off` skips it). K8G honors both
   only from the analyzer configured with the name `learned`
   (`k8g learn serve`, which verifies packs before serving them); another
   analyzer declaring them runs as a plain analyzer and the report says so
   in a limitation. K8G refuses an
   analyzer whose versions do not include `v1alpha1` before it sends any
   evidence. K8G calls Describe once per process
   and again after a failed call.
2. **Analyze.** K8G sends one request per analysis pass, and skips the call
   when no object of the declared kinds was collected:
   - `scope`: the collected namespace (`*` with `all_namespaces`) and, for
     `diagnose` and `investigate`, the `kind/name` target. All objects of the
     declared kinds are sent either way.
   - `coverage`: one entry per declared kind with `COMPLETE`, `PARTIAL`,
     `FORBIDDEN`, `NOT_COLLECTED` or `UNAVAILABLE` and K8G's coverage reason.
     **An analyzer must not conclude that an object is absent unless its kind
     is `COMPLETE`**: for any other status, K8G could not see everything.
   - `objects`: each with its bundle evidence ID, identity (`api_version`,
     `kind`, `namespace`, `name`, `uid`), owner references, hashed labels, the
     declared label keys that are present (plaintext keys, never values) and
     every other minimized observation field as a `google.protobuf.Struct` with
     the bundle's JSON names (`phase`, `containers`, `conditions`, `desired`,
     `servicePorts`, ...).

   The analyzer answers with `status` and findings:
   - `STATUS_OK` with no findings means it checked the objects and found
     nothing. `STATUS_ERROR` (with a short `error` text) means it could not
     check them; K8G ignores any findings in that response. A response without
     a status is invalid.
   - Each finding has a `rule_id` (lowercase letters, digits, `-` and `.`,
     1-64 characters), a severity (`SEVERITY_INFO`, `SEVERITY_WARNING`,
     `SEVERITY_CRITICAL`), a `resource`, an `explanation`, up to five
     `next_steps` and an optional confidence (low when unset).

3. **Routines** (only with the `routines` capability, gRPC only). After
   merging findings, K8G sends the collection time and the distinct rule IDs
   of the pass (at most 256). The analyzer answers, per rule, whether a
   learned routine repeats at that hour: pack, generation, entry
   (`routine:<series>`), detail and an optional note. K8G keeps an answer
   only for a rule it asked about, with a generation and a valid entry,
   sanitizes its text and attaches it as `learned` context. It never hides
   a finding, changes a severity or marks the report partial; a failed call
   adds a limitation. `k8g learn serve` implements this (see
   [learning](learning.md)).

The request contains no credentials, kubeconfig, Secret data, environment
variables, Event messages or log text; K8G does not collect them. Label keys
and values are hashed exactly as in the bundle: `hex(sha256(JSON(string)))`,
so `owner` is the SHA-256 of `"owner"` with the quotes.

### What K8G does with a response

| Check | Result |
|---|---|
| `resource` matches exactly one sent object by kind, namespace and name (and `uid` and `api_version` when set) | otherwise dropped |
| `rule_id` and severity are valid | otherwise dropped |
| text sanitized: whitespace collapsed, control characters removed, secret and PII shapes redacted, explanation capped at 512 characters, next steps at 256 | empty explanation dropped |
| at most `--external-analyzer-max-findings` (and the analyzer's own `max_findings`) per pass, duplicates removed | extra findings dropped |
| severity above `--external-analyzer-max-severity` | lowered to it |

Dropped and lowered findings are counted in the report's limitations and logged
as rate-limited warnings naming the analyzer. Accepted findings are reported as
`ext.<name>.<rule_id>`, where `<name>` is the name the operator configured, not
the one the analyzer reports; `analyzerVersion` is the version from Describe.
Their evidence reference is the object's evidence record, they carry
`"advisory": true` in JSON and an `advisory` mark in tables, and they join
incidents on the same resource as built-in findings.

### Severity of advisory findings

An external finding keeps its own severity in the report, but K8G checks only
that it refers to a collected object, not its reasoning. A compromised or
careless analyzer could report everything as critical, so what that severity
decides is bounded. The same rules apply to [local rules](local-rules.md)
(`local.*`), which are advisory too:

| Where severity is used | Without a declaration | With `--external-analyzer-max-severity critical` |
|---|---|---|
| Severity of an incident with built-in findings (incidents table, `--db` history, `watch` notifications and outbox, MCP and A2A incident outputs) | the highest built-in severity; advisory findings never raise it | the highest of all findings |
| Severity of an incident made only of advisory findings | theirs, at most `warning` | theirs, up to `critical` |
| `--fail-on critical` (scan, diagnose, investigate, replay, incidents, watch) | an advisory finding never trips it | a critical advisory finding trips it |
| `k8g_findings` and `k8g_findings_by_rule` metrics by severity, learned ranking priors | an advisory finding counts at most as `warning` | its own severity |

`--fail-on warning` trips on any finding, advisory or not, as before.

`--external-analyzer-max-severity` takes `info`, `warning` or `critical`. Unset,
external findings keep their severity (up to critical) and count at most as
warning. Set, it also lowers external findings above it, and it is the cap for
advisory findings in incidents and gates: `info` keeps an incident made only of
advisory findings at `info`, and `critical` declares that you trust your
analyzers like K8G's own analyzers. Declare it with the flag, with
`externalAnalyzers.maxSeverity` in the `--config` file, or with
`externalAnalyzers.maxSeverity` in the Helm chart. When the flag and the
`--config` file both declare it and differ, the command stops with exit 2:
neither overrides the other.

The cap is part of the run, never of a file: a stored report, a replayed
bundle or the incidents database cannot raise it. The REST API, MCP, A2A,
metrics, console and operator modes do not run external analyzers or local
rules, so their incidents and colors come from built-in findings only.

An analyzer that cannot be reached, times out, sends an oversized or invalid
response, speaks another protocol version or reports `STATUS_ERROR` adds a
coverage entry `external-analyzer/<name>` with status `unavailable` and reason
`external-analyzer-<reason>`, plus a limitation. The report becomes `partial`,
so `watch` does not resolve incidents from that sample and
`--require-complete` exits 3. None of that analyzer's findings are kept, and
the run itself does not fail.

External findings are excluded from the investigation planner (primary finding,
runbook choice, advisor prompt and options), from retrieval queries for the
advisor and from fine-tuning dataset export. Similar past incidents offered
to a model or an MCP client list only built-in rule IDs, and an incident
that external findings or local rules opened alone is not offered. Their analyzer IDs never match a
typed runbook, even approximately, and never map to a remediation operation.

## Transports

Both transports carry the same messages and use the same limits: 16 MiB per
request, 1 MiB per response, one deadline per call (`--external-analyzer-timeout`,
default 10s, 1s-60s), at most 16 analyzers, run at most
`--external-analyzer-concurrency` at a time (default 4).

### gRPC

```bash
k8g scan --external-analyzer owner-label=unix:///var/run/k8g-analyzers/owner-label/owner-label.sock \
  --external-analyzer-uid owner-label=65540
```

- `unix:///absolute/path.sock` is the intended setup: a sidecar running as
  its own UID, with its socket in an emptyDir only it and K8G mount (see
  the chart's `externalAnalyzers` values).
- Before connecting, and on every reconnection, K8G checks the socket: it
  must be a socket, not a symlink, owned by the UID declared with
  `--external-analyzer-uid name=UID` or, without one, by you or root. Its
  directory must be owned by the socket's owner, you or root, and not be
  writable by group or others unless it is sticky (like `/tmp`) or a UID is
  declared on Linux. On Linux a declared UID is also checked against the
  process serving the socket (SO_PEERCRED), so another account cannot pass
  for the analyzer even from a directory it can write, such as a shared
  emptyDir. On other systems only the socket file's owner is checked. A
  refused socket makes the analyzer unavailable with reason
  `external-analyzer-untrusted-peer`, before any evidence is sent.
- `host:port` on a loopback address uses local credentials, which refuse a
  non-local peer. Any other address requires TLS:
  `--external-analyzer-ca` verifies the server, and `--external-analyzer-cert`
  with `--external-analyzer-key` add a client certificate.
- No proxy is used, gRPC retries and service config are disabled, and K8G
  retries a call once only when the analyzer was unavailable and time remains.
  K8G waits for the connection within the deadline, so a sidecar that starts a
  moment after the scanner is still reached.
- K8G only calls analyzers; it serves no gRPC endpoint, reflection or admin
  service for them.

### Exec

```bash
k8g replay --file bundle.json --external-analyzer-exec lb-ports=/opt/k8g/analyzers/lb-ports.sh
```

For scripts without a gRPC stack. K8G runs the program directly, without a
shell, as `<path> describe` or `<path> analyze`, writes the request as protobuf
JSON to stdin and reads exactly one protobuf JSON document from stdout (field
names in lowerCamelCase or as in the proto, enums as names such as
`"SEVERITY_WARNING"`; unknown fields are an error).

- This runs a local program with your OS privileges, an explicit opt-in like
  `--allow-exec-auth`. The path must be absolute; the resolved file must be a
  regular executable owned by you or root and not group- or world-writable,
  in a directory owned by you or root that is not group- or world-writable
  either. Every directory above it, up to `/`, must be owned by you or root
  and either not group- or world-writable or sticky (like `/tmp` or
  `/nix/store`, where others cannot rename an entry they do not own). The
  check repeats before every call, and K8G runs the resolved path it
  checked, never the configured path again: a symlink repointed after the
  check does not change what runs, and only you or root can replace the
  resolved file. `$0` of a script is that resolved path.
- The environment is empty except `PATH=/usr/local/bin:/usr/bin:/bin`,
  `LANG=C.UTF-8` and `K8G_ANALYZER_PROTOCOL=v1alpha1`. The working directory
  is a fresh temporary directory, removed afterwards.
- stdout is capped at 1 MiB; stderr is capped at 64 KiB and logged at debug
  level, never written to K8G's own output (which may carry a report or the
  MCP stdio protocol).
- The program runs in its own process group, which K8G kills when the call
  returns, at the deadline or not: a child left in the background does not
  outlive the call. This is cleanup, not a sandbox: a descendant that leaves
  the group on purpose (`setsid`, a double fork into a new group) is not
  killed, and the program can do anything your account can. Install only
  analyzers you trust, or run them as gRPC sidecars under their own UID.
- Exec analyzers are supported on Linux and macOS only.

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `--external-analyzer name=target` | | gRPC analyzer; repeatable |
| `--external-analyzer-exec name=/path` | | exec analyzer; repeatable |
| `--external-analyzer-uid name=UID` | | UID that must own the unix socket of `name` and serve it; repeatable |
| `--external-analyzer-timeout` | `10s` | deadline of each call, 1s-60s |
| `--external-analyzer-max-findings` | `200` | findings accepted per analyzer per pass, 1-1000 |
| `--external-analyzer-max-severity` | unset | highest severity of an external finding and cap for advisory findings in incidents and gates (`info`, `warning` or `critical`; unset counts them at most as `warning`); see [Severity of advisory findings](#severity-of-advisory-findings) |
| `--external-analyzer-concurrency` | `4` | analyzers run at once, 1-16 |
| `--external-analyzer-ca`, `-cert`, `-key` | | TLS for non-loopback gRPC targets |

Names are 1-32 lowercase letters, digits or `-`, unique per run.

`k8g doctor` takes the same flags and asks each analyzer to describe itself
through the same transport, socket owner and peer checks as a scan, without
sending evidence. Each analyzer gets a row with its version and kinds, or
the reason a scan would report it unavailable and what to change.

## Examples

- [`examples/analyzers/python-grpc`](../examples/analyzers/python-grpc): a
  gRPC sidecar in Python that flags Deployments without an `owner` label,
  with a Dockerfile that generates the stubs from the proto at build time.
- [`examples/analyzers/exec-bash`](../examples/analyzers/exec-bash): bash and
  jq; flags LoadBalancer Services that expose ports other than 80 and 443.
- [`examples/analyzers/exec-python`](../examples/analyzers/exec-python):
  standard-library Python; flags Pods that run as the `default`
  ServiceAccount.

The exec examples run in the test suite against `testdata/replay.json`.

## Writing an analyzer

- Declare only the kinds you need: nothing else is sent.
- Report findings only about objects in the request, using the `ref` you
  received.
- Check `coverage` before reasoning about what is missing.
- Return `STATUS_OK` with an empty list when everything passes, and
  `STATUS_ERROR` when you could not decide; never encode an error as a finding.
- Keep explanations factual and short. They are shown to people as untrusted
  text and are not sent to models.

## Generated code

The Go code in `internal/extanalyzer/analyzerpb` is generated and committed.
`make proto` regenerates it with pinned versions of `buf`,
`protoc-gen-go` and `protoc-gen-go-grpc`, run as local plugins (no hosted
generation service); `make proto-check` fails when the committed code is out of
date. Both need network access to the Go module proxy.
