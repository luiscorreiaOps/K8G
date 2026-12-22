# Roadmap

Direction, not commitments. Items move as they are validated; see
[CHANGELOG.md](CHANGELOG.md) for what has shipped.

## Releases and distribution

- First tagged release through the release workflow (signed binaries, image,
  chart, SBOM and provenance).
- Stable `v1` schemas for bundles, reports and plans; the compatibility and
  deprecation policy is proposed in [ADR 0002](docs/adr/0002-schema-stability.md).

## Platform coverage

- Validation on live GKE and AKS clusters alongside kind and EKS; their
  audit-log export formats are already parsed.

## Diagnostics

- `k8g reach` evaluation of other CNI-specific policies (Calico, Antrea)
  and Cilium L7 rules.
- Interruption events from GKE and AKS node lifecycle controllers.

## Remediation

- Additional allowlisted operations beyond scale, restart, fix-probe,
  bump-memory-limit and bump-cpu-request, each with its own verifier.
- External key custody (KMS or HSM) and multi-party approval.

## Integrations

- ServiceNow adapter for incidents (Slack, Teams, PagerDuty, Jira and signed
  generic webhooks are supported).
