# Container OOMKilled

Applies to findings `pod.oom-killed` on Deployment/payments/api and other workloads.

## Symptoms

The container terminated with reason OOMKilled and exit code 137. The kernel
stopped the process because its resident memory reached the container memory
limit.

## Checks

1. Compare the memory limit with the working set in the last hour.
2. Look for a recent release that changed heap settings or caching.
3. Confirm the node itself was not under memory pressure.

## Remediation

Raise the memory request and limit together with the `bump-memory-request`
operation, then watch the working set for one traffic peak.
