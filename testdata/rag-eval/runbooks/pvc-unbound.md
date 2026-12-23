# PersistentVolumeClaim not bound

A claim stays Pending, so Pods that mount it cannot start.

## Checks

- The StorageClass exists and has a working provisioner.
- With `WaitForFirstConsumer`, the claim binds only after a Pod is scheduled.
- The requested access mode is supported by the storage driver.

## Remediation

Fix the StorageClass name or provisioner, or create a matching PersistentVolume.
