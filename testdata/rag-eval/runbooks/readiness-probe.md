# Readiness probe failing

Pods run but never become Ready, so the Service has no ready endpoints and
traffic fails.

## Checks

- Compare the probe path and port with what the application serves.
- Check that dependencies required for readiness are reachable.

## Remediation

Fix the probe configuration or the dependency; do not remove the probe.
