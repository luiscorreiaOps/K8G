# Certificate expiring

A TLS certificate managed by cert-manager is close to its expiry date or
failed renewal.

## Checks

- Read the Certificate and CertificateRequest status conditions.
- Confirm the Issuer can reach the ACME server or the CA.

## Remediation

Fix the Issuer and trigger a renewal; rotate the Secret consumers if needed.
