# DNS resolution failures

Applications report lookup errors such as `no such host` or timeouts.

## Checks

- CoreDNS Pods in `kube-system` are Ready and not restarting.
- The Service `kube-dns` has endpoints.
- High `ndots` values multiply queries for external names.

## Remediation

Scale CoreDNS, fix its NetworkPolicy, or lower ndots in the Pod dnsConfig.
