#!/usr/bin/env python3
"""Deploy the Guardian enforcement webhook into the disposable lab only.

Generates a self-signed certificate, deploys the webhook into
k8g-action-lab and registers a ValidatingWebhookConfiguration that denies
only deleting the k8g-action-lab Namespace and its scale-demo Deployment.

The Namespace rule cannot be narrowed by namespaceSelector, so it uses
failurePolicy Ignore and a webhook outage never blocks deleting other
namespaces. The Deployment rule is limited to namespaces labelled
k8g.io/action-lab=true and uses failurePolicy Fail.
"""
import base64
import json
import os
import subprocess
import tempfile
from pathlib import Path

# Suppress the first-run welcome message and its state file.
os.environ.setdefault("K8G_NO_WELCOME", "1")

root = Path(__file__).resolve().parents[1]
os.chdir(root)
CTX = "kind-k8g-lab"
NAMESPACE = "k8g-action-lab"
SERVICE = "k8g-guardian-webhook"
assert os.environ.get("KUBECONFIG"), "dedicated lab KUBECONFIG required"
BIN = str(root / "bin/k8g")
assert Path(BIN).is_file(), "build bin/k8g first (make build)"


def kubectl(*args, input=None):
    return subprocess.check_output(["kubectl", "--context", CTX, *args], input=input, text=True)


server = json.loads(kubectl("config", "view", "--minify", "--raw", "-o", "json"))["clusters"][0]["cluster"]["server"]
assert server.startswith(("https://127.0.0.1:", "https://localhost:")), "refusing a nonlocal cluster"
assert kubectl("get", "node", "k8g-lab-control-plane", "-o", "name").strip() == "node/k8g-lab-control-plane"

kubectl("apply", "-f", "examples/lab/remediation.yaml")  # ensures the namespace/labels exist

cert_dir = Path(tempfile.mkdtemp(prefix="k8g-webhook-cert-")) / "certs"
subprocess.run([BIN, "guardian-webhook", "generate-cert", "--out-dir", str(cert_dir), "--service", SERVICE, "--namespace", NAMESPACE], check=True)

subprocess.run(["kubectl", "--context", CTX, "-n", NAMESPACE, "delete", "secret", f"{SERVICE}-certs", "--ignore-not-found"], check=True)
kubectl("-n", NAMESPACE, "create", "secret", "generic", f"{SERVICE}-certs",
        f"--from-file=tls.crt={cert_dir / 'tls.crt'}", f"--from-file=tls.key={cert_dir / 'tls.key'}")

kubectl("apply", "-f", "examples/lab/guardian-webhook/guardian-webhook.yaml")
kubectl("-n", NAMESPACE, "rollout", "status", f"deployment/{SERVICE}", "--timeout=60s")

ca_bundle = base64.b64encode((cert_dir / "ca.crt").read_bytes()).decode()
webhook_config = {
    "apiVersion": "admissionregistration.k8s.io/v1",
    "kind": "ValidatingWebhookConfiguration",
    "metadata": {"name": "k8g-guardian-lab"},
    "webhooks": [
        {
            "name": "k8g-guardian-namespaces.k8g.io",
            "admissionReviewVersions": ["v1"],
            "sideEffects": "None",
            "timeoutSeconds": 3,
            "failurePolicy": "Ignore",
            "clientConfig": {
                "service": {"name": SERVICE, "namespace": NAMESPACE, "path": "/validate", "port": 8443},
                "caBundle": ca_bundle,
            },
            "rules": [{"apiGroups": [""], "apiVersions": ["v1"], "operations": ["DELETE"], "resources": ["namespaces"]}],
        },
        {
            "name": "k8g-guardian-deployments.k8g.io",
            "admissionReviewVersions": ["v1"],
            "sideEffects": "None",
            "timeoutSeconds": 3,
            "failurePolicy": "Fail",
            "namespaceSelector": {"matchLabels": {"k8g.io/action-lab": "true"}},
            "clientConfig": {
                "service": {"name": SERVICE, "namespace": NAMESPACE, "path": "/validate", "port": 8443},
                "caBundle": ca_bundle,
            },
            "rules": [{"apiGroups": ["apps"], "apiVersions": ["v1"], "operations": ["DELETE"], "resources": ["deployments"]}],
        },
    ],
}
kubectl("apply", "-f", "-", input=json.dumps(webhook_config))
print(json.dumps({"service": f"{SERVICE}.{NAMESPACE}.svc", "webhookConfiguration": "k8g-guardian-lab", "scope": "k8g-action-lab namespace delete and its scale-demo Deployment delete only"}, indent=2))
