# CrashLoopBackOff

A container that exits repeatedly is restarted with an exponential back-off.

## Symptoms

The Pod shows CrashLoopBackOff and the restart count keeps increasing.

## Checks

- Read the logs of the previous container instance (`kubectl logs --previous`).
- Check that the liveness probe does not kill a slow-starting process.
- Verify that required configuration and Secrets are mounted.

```sh
kubectl logs deploy/api --previous --tail=100
```

## Remediation

Fix the startup error. Restarting the rollout does not help while the cause remains.
