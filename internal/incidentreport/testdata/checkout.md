# Postmortem draft: incident checkout

_Drafted by K8G from stored records only (incident, investigations, remediations and ranking labels). No model was used. Review every statement before sharing._

## Summary

- Deployment/shop/checkout in cluster c1: severity critical, lifecycle resolved, 2 occurrence(s) between 2026-11-02T10:00:00Z and 2026-11-02T10:20:00Z. (source: incident record)
- Rules: pod.oom-killed, pod.crash-loop. (source: incident record)

## Timeline

- 2026-11-02T09:55:00Z: Change (rollout) on Deployment/shop/checkout: image changed to shop/checkout:2.1 \*new\* &lt;b&gt; (source: investigation 2026-11-02T10:02:00Z)
- 2026-11-02T10:00:00Z: First seen. (source: incident record)
- 2026-11-02T10:00:30Z: First failure signal of Deployment/shop/checkout. (source: investigation 2026-11-02T10:02:00Z)
- 2026-11-02T10:01:00Z: Evidence ev-oom observed on Pod/shop/checkout-7d9f. (source: incident record)
- 2026-11-02T10:02:00Z: Investigation started; stopped with snapshot-query-budget-exhausted. (source: investigation 2026-11-02T10:02:00Z)
- 2026-11-02T10:05:00Z: Remediation bump-memory-request on Deployment/shop/checkout started. (source: remediation plan plan-1)
- 2026-11-02T10:16:00Z: Remediation bump-memory-request finished with status verification-failed. (source: remediation plan plan-1)
- 2026-11-02T10:18:00Z: Remediation bump-memory-request on Deployment/shop/checkout started. (source: remediation plan plan-2)
- 2026-11-02T10:19:00Z: Labelled actionable by system:remediation (remediation-verified). (source: ranking label 2)
- 2026-11-02T10:20:00Z: Last seen. (source: incident record)
- 2026-11-02T10:25:00Z: Labelled actionable by alice (operator). (source: ranking label 1)
- 2026-11-02T13:00:00Z: Marked resolved: a later complete collection no longer observed it. (source: incident record)

## Impact

- Blast radius of Deployment/shop/checkout: 3 related resource(s), 2 of 3 observed (coverage 0.67). It may be larger: part of it was not observed. (source: investigation 2026-11-02T10:02:00Z)
- Concurrent incident cart on Deployment/shop/cart (severity warning) overlapped in time; co-occurrence only. (source: investigation 2026-11-02T10:02:00Z)

## Root cause

_Hypotheses are not causal proof; each keeps the state the evaluator gave it._

- Hypothesis memory-limit on Pod/shop/checkout-7d9f: state supporting-event-observed, role probable-cause, confidence 0.62, 1 supporting, 0 confirming, 0 contradicting evidence reference(s). Not causal proof. Container exceeded its memory limit. (source: investigation 2026-11-02T10:02:00Z)
- Hypothesis probe-failure on Pod/shop/checkout-7d9f: state insufficient-evidence, 0 supporting, 0 confirming, 0 contradicting evidence reference(s). Not causal proof. No probe failure events. (source: investigation 2026-11-02T10:02:00Z)

## Detection

- Detected at 2026-11-02T10:00:00Z from 2 finding(s), correlated by ownership (not causal proof). (source: incident record)
- 2026-11-02T10:02:00Z: Investigation followed runbook oom-killed, step order from deterministic, 1 step(s). (source: investigation 2026-11-02T10:02:00Z)

## Resolution

- 2026-11-02T10:05:00Z: Remediation bump-memory-request on Deployment/shop/checkout: status verification-failed, stage verify. (source: remediation plan plan-1)
- 2026-11-02T10:18:00Z: Remediation bump-memory-request on Deployment/shop/checkout: status verified, stage verify. (source: remediation plan plan-2)
- 2026-11-02T10:25:00Z: Operator note (unverified; alice): Raised the request to 512Mi; see \[runbook\](http://x) \| \`kubectl\` \[redacted:aws-access-key\] (source: ranking label 1)
- 2026-11-02T13:00:00Z: Marked resolved: a later complete collection no longer observed it. (source: incident record)

## Action items

- Follow up remediation bump-memory-request on Deployment/shop/checkout: verification failed. (source: remediation plan plan-1)
- Review the operator note (unverified; alice): Raised the request to 512Mi; see \[runbook\](http://x) \| \`kubectl\` \[redacted:aws-access-key\] (source: ranking label 1)

## Evidence gaps

- Investigation incomplete: its query budget ran out. (source: investigation 2026-11-02T10:02:00Z)
- Recent changes: Events older than 1h have expired (source: investigation 2026-11-02T10:02:00Z)
- Probe logs failed: loki timeout\[2J (source: investigation 2026-11-02T10:02:00Z)
- Hypothesis probe-failure on Pod/shop/checkout-7d9f: no supporting evidence was found. (source: investigation 2026-11-02T10:02:00Z)
- Blast radius uncertain: part of it was not observed. (source: investigation 2026-11-02T10:02:00Z)
