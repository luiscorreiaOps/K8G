# ImagePullBackOff

The kubelet cannot pull the container image.

## Checks

- Verify the image tag exists in the registry.
- Check `imagePullSecrets` and registry credentials.
- Check whether the registry rate-limits anonymous pulls.

## Remediation

Correct the image reference or the pull secret and let the kubelet retry.
