# Pod stuck in Pending

The scheduler could not place the Pod on any node.

## Checks

- Read the FailedScheduling event: insufficient cpu or memory, taints without
  tolerations, node affinity or topology spread constraints.
- Check whether the cluster autoscaler or Karpenter can add capacity.

## Remediation

Reduce requests, add a toleration or add nodes with matching labels.
