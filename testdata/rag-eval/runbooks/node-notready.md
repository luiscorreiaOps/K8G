# Node NotReady

The kubelet stopped reporting status, or the node reports DiskPressure,
MemoryPressure or a network problem.

## Checks

- Look for Karpenter or cloud provider interruption events.
- Check kubelet and container runtime health on the host.
- Check disk usage under the container runtime directory.

## Remediation

Cordon and drain the node, then replace it.
