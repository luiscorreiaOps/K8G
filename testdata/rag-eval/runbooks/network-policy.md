# NetworkPolicy blocks traffic

Connections between workloads time out after a NetworkPolicy change.

## Checks

- Run `k8g reach` between the source and destination Pods.
- Check that egress to DNS is allowed when default deny is in place.

## Remediation

Add an explicit allow rule for the required port and peer.
