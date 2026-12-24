# Local rules

Local rules teach K8G about one cluster without a release: a team's naming
convention, a job that must run before a service starts, a configuration
problem that keeps coming back. A rule is data, not code. It compares fields
of the evidence K8G already collected and, when they match, adds an advisory
finding with the team's own explanation and next steps.

```bash
k8g rules check --file rules.json --positive broken-1.json --positive broken-2.json --healthy ok-1.json
k8g scan -n payments --local-rules rules.json
```

`--local-rules` works with `scan`, `diagnose`, `investigate`, `replay`,
`incidents` and `watch`.

## What a rule can and cannot do

| A local rule | |
|---|---|
| adds findings named `local.<name>` | never removes, hides or changes a built-in finding |
| reports `info` or `warning` | never `critical` |
| joins the incident of its resource, marked `advisory` | never raises that incident above its built-in severity (see below) |
| reads minimized evidence fields and labels by hash | runs no code, regular expression or template; sees no Secret, log or Event text |
| has an explanation and next steps written by the team | never reaches a model prompt, never selects a runbook or a remediation operation |
| expires at most 180 days after it was created | an expired rule is skipped and the report says so |

The rules file is trusted configuration: it must be a regular file, not a
symlink, owned by you or root, not writable by group or others, at most
1 MiB, with at most 200 rules. Text with control characters or secret shapes
is refused.

An incident's severity comes from its built-in findings. An incident made
only of local-rule or external-analyzer findings takes their severity, at
most `warning`, and `--fail-on critical` never trips on them. Only an explicit
`--external-analyzer-max-severity critical` (flag, `externalAnalyzers.maxSeverity`
in `--config`, or the Helm value) lets advisory findings count like built-in
ones; a local rule still reports at most `warning`. The full table is in
[external analyzers](external-analyzers.md#severity-of-advisory-findings).

The same file rules apply to the runbook directory of `k8g docs index --path`
and `--runbooks-path` (investigate, mcp, mcp serve-http, a2a-serve), whose text
reaches model prompts and MCP/A2A clients: the directory given must not be a
symbolic link, and it, its subdirectories and its Markdown files must be owned
by you or root and not writable by group or others. A refusal names the path
and the fix, `chmod go-w <path>`. Symbolic links inside the directory are not
followed: a symlinked Markdown file is refused and a symlinked directory is
skipped.

## Format

```json
{
  "schemaVersion": "k8g.io/local-rules/v1alpha1",
  "cluster": "",
  "rules": [
    {
      "id": "local.payments-config-pending",
      "description": "Payments API Pods waiting on the configuration the release job creates",
      "severity": "warning",
      "created": "2026-12-23T00:00:00Z",
      "expires": "2027-03-23T00:00:00Z",
      "match": {"kind": "Pod", "namespaces": ["payments"]},
      "when": [
        {"field": "containers[].waiting", "op": "eq", "value": "CreateContainerConfigError"},
        {"field": "labels.team", "op": "eq", "value": "payments"}
      ],
      "explanation": "The payments API reads its database URL from a ConfigMap the release job creates; when the job did not run, every Pod waits here.",
      "nextSteps": ["Check the last run of the payments release job before editing the Deployment."]
    }
  ]
}
```

`cluster`, when set, is the `cluster` field of the bundles the rules were
written for (the SHA-256 of the cluster's API endpoint and CA, as in
`k8g scan -o json`); on any other cluster no rule of the file runs. The pin
belongs to each rule: when `--local-rules` is combined with learned packs, an
unpinned hand-written rule still runs on every cluster, a pinned one only on
its cluster, and the report lists the rules it skipped for being pinned
elsewhere. A rule fires when every condition in `when` holds.

### Conditions

`field` is a dot path of the evidence's JSON names, as in a bundle
(`phase`, `containers[].waiting`, `conditions[].reason`, `desired`,
`ref.name`). A segment ending in `[]` visits every element of a list.
`labels.<key>` tests a label by its plaintext key and value; K8G compares
hashes, because labels are stored hashed.

| op | operand | holds when |
|---|---|---|
| `eq`, `in`, `prefix` | `value`, `values`, `value` | any value at the path matches |
| `ne`, `notIn` | `value`, `values` | no value matches (also when the field is absent) |
| `gt`, `gte`, `lt`, `lte` | `number` | any numeric value compares |
| `exists`, `absent` | none | the field has, or has no, non-empty value |
| `any` | `where` | one element of the list satisfies every `where` condition |

Fields K8G leaves out when empty, zero or false count as absent. `any`
keeps conditions on the same element: `conditions[]` with `type` `Available`
and `status` `False` does not match a Deployment whose False condition is a
different one.

## The replay gate

`k8g rules check` replays each rule over saved bundles (`--export`, or the
Evidence Vault). A rule passes when it fires in at least `--min-positive`
(default 2) bundles of the problem it describes and in none of the bundles of
the cluster working normally. A rule is accepted on evidence only: without at
least one positive and one healthy bundle nothing passes. Every bundle must
come from one cluster, and a pinned rule must be pinned to that cluster; a
rule never runs on another cluster's bundles, so "no false alarm" there would
prove nothing. The command exits with 3 when any rule fails, like
`k8g doctor`, and with 2 for an invalid rules file, bundle or flag.
`-o json` and `-o yaml` print the same result as data.

`k8g doctor --local-rules FILE` loads the file with the same checks and runs
the rules on the cluster it collects, so expired rules and rules pinned to
another cluster, which every scan skips, show up as a warning.

```
RULE                           POSITIVE  HEALTHY  FINDINGS  STATUS  REASON
local.payments-config-pending  2/2       0/2      4         ok      -
local.any-config-pending       2/2       2/2      8         fail    fires in a healthy bundle (false alarm)

Rules 3f9c2a7b1d04: 1 of 2 rule(s) passed; each must fire in at least 2 of 2 positive bundle(s) and in none of 2 healthy bundle(s)
```
