---
name: k8g
description: Diagnose a Kubernetes namespace with K8G - collect read-only evidence, analyze it into findings and incidents, investigate one workload, and draft a reviewable fix. Use when asked why a workload is failing, what changed before a failure, whether a Service has endpoints, why a Pod will not schedule, or to prepare a remediation that a human still has to approve.
---

# K8G

K8G reads a Kubernetes namespace and reports findings backed by evidence.
Everything below is read-only. Nothing here changes a cluster.

## Before anything else

Run `k8g doctor` once. It reports whether the kubeconfig, the context and
the access it needs are in place, and names the fix for each failing check.
If it fails, say so and stop: a scan on a cluster it cannot read produces
partial coverage, not an answer.

## The three commands that answer most questions

```bash
k8g scan -n <namespace> -o json          # findings, one per real problem
k8g incidents -n <namespace> -o json     # the same findings grouped by owning workload
k8g investigate <kind>/<name> -n <namespace> -o json   # one workload, step by step
```

Read `status` first. `complete` means the lists were read in full;
`partial` means something was not, and `coverage` says which resource and
why. A partial scan is a partial answer, and reporting it as complete is
the worst mistake available here.

Each finding carries `analyzer` (the rule), `severity`, `explanation`,
`nextSteps`, `evidenceRefs` and `confidence`. Quote the explanation; do
not improve it. `k8g explain <rule>` gives the rule's meaning, its usual
causes and the read-only `kubectl` commands that check it, with no model
involved.

## What the output does and does not claim

- A finding is an observation with evidence, not a cause.
- `investigate` ranks hypotheses. A hypothesis whose state is
  `contradicted` has been refuted by an independent observation and ranks
  at zero confidence: do not repeat it as a possibility. One marked
  `independently-confirmed` is supported by a second source. `role` is
  never `proven-cause`, so never write that K8G proved a cause.
- Changes that preceded a failure are timing, not causation. Say "preceded"
  and not "caused".
- Anything marked unverified, advisory or `aiExplanation` came from a model
  and must be reported as unverified.

## Going further, when the question needs it

```bash
k8g select -n <ns> -l app=<label> --status failing   # which resources share what
k8g correlate -n <ns> -l app=<label> --with <kind>/<name>   # relate them to one other resource
k8g reach -n <ns> --from <pod> --to <pod>            # what NetworkPolicy allows
k8g logs <pod> -n <ns> --container <name>            # bounded, sanitized log lines
k8g topology -n <ns>                                 # how resources relate
```

## Preparing a fix

`k8g plan` drafts a typed, bounded change and never applies it:

```bash
k8g plan suggest -n <namespace> -o json              # which operation each finding justifies
k8g plan scale <kind>/<name> -n <ns> --replicas <n>
k8g plan restart <kind>/<name> -n <ns>
```

A plan is a draft. Executing one needs a signed approval, a policy that
allowlists that exact target and operation, and a human. Never present a
plan as something that has been done, and never suggest a `kubectl`
command that mutates the cluster as an alternative.

## Rules that are not negotiable

1. Report what the output says. Do not fill gaps with what is usually true
   of Kubernetes.
2. Keep partial coverage visible.
3. Call a correlation a correlation.
4. Run nothing that writes. Every command in this skill is read-only;
   `k8g --help` marks the ones that are not.
