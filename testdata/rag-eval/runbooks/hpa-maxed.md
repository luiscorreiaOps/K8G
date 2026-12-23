# HorizontalPodAutoscaler at maximum replicas

The autoscaler wants more replicas than `maxReplicas` allows, so latency grows
under load.

## Checks

- Compare current utilization with the target.
- Check that the cluster has room for more replicas.

## Remediation

Use the `raise-hpa-max` operation to raise maxReplicas within the approved limit.
