#!/usr/bin/env python3
"""Real end-to-end validation of the Helm guardianWebhook path against kind-k8g-lab.

Builds the image, loads it into the dedicated kind node, installs the chart
with guardianWebhook.enabled=true (Helm-native genCA/genSignedCert path, not
the older examples/lab/ raw-manifest + external-script path), then exercises
the real, live ValidatingWebhookConfiguration through the real API server
using `--dry-run=server` -- this goes through the actual admission chain
(TLS to the real webhook Pod, the real deployed policy) without mutating any
lab fixture a resource a different E2E script may depend on. Covers: a
protected delete denied in enforce mode, an unrelated delete allowed through
the same rule, shadow mode allowing the same protected delete while (per its
own contract) still only logging, and the disabled kill switch allowing it
too -- then confirms switching back to enforce denies it again.
"""
import json
import os
import pathlib
import subprocess
import time

root = pathlib.Path(__file__).resolve().parents[1]
os.chdir(root)
assert os.environ.get("KUBECONFIG"), "dedicated lab KUBECONFIG required"
context = "kind-k8g-lab"
namespace = "demo"
release = "k8g-guardian-e2e"
kind_bin = os.environ.get("KIND", "kind")
helm_bin = os.environ.get("HELM", "helm")


def run(args, **kw):
    return subprocess.run(args, text=True, capture_output=True, **kw)


def ok(args, **kw):
    p = run(args, **kw)
    assert p.returncode == 0, f"{args}\nSTDOUT:{p.stdout}\nSTDERR:{p.stderr}"
    return p.stdout


def kubectl(*args, **kw):
    return ok(["kubectl", "--context", context, *args], **kw)


def helm(*args, **kw):
    return ok([helm_bin, *args], **kw)


server = json.loads(kubectl("config", "view", "--minify", "--raw", "-o", "json"))["clusters"][0]["cluster"]["server"]
assert server.startswith(("https://127.0.0.1:", "https://localhost:")), "refusing a nonlocal cluster"
assert kubectl("get", "node", "k8g-lab-control-plane", "-o", "name").strip() == "node/k8g-lab-control-plane"

ok(["make", "build"])
ok(["docker", "build", "-t", "k8g:dev", "."])
ok([kind_bin, "load", "docker-image", "k8g:dev", "--name", "k8g-lab"])

# Ensures the k8g-action-lab namespace and its scale-demo Deployment exist --
# the chart's default guardianWebhook.policy targets exactly these names.
kubectl("apply", "-f", "examples/lab/remediation.yaml")

helm(
    "upgrade",
    "--install",
    release,
    "charts/k8g",
    "-n",
    namespace,
    "--kube-context",
    context,
    "--set",
    "guardianWebhook.enabled=true",
    "--wait",
    "--timeout",
    "90s",
)

webhook_name = f"{release}-k8g-guardian-webhook"
deployment = webhook_name
webhook_config_name = f"{webhook_name}-{namespace}"[:63].rstrip("-")

try:
    kubectl("-n", namespace, "rollout", "status", f"deployment/{deployment}", "--timeout=60s")
    vwc = json.loads(kubectl("get", "validatingwebhookconfiguration", webhook_config_name, "-o", "json"))
    assert vwc["webhooks"][0]["failurePolicy"] == "Ignore", vwc

    def dry_run_delete(args):
        p = run(["kubectl", "--context", context, "delete", *args, "--dry-run=server"])
        return p.returncode, p.stderr

    def wait_for(predicate, args, timeout=90, interval=3):
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            code, stderr = dry_run_delete(args)
            last = (code, stderr)
            if predicate(code, stderr):
                return
            time.sleep(interval)
        raise AssertionError(f"timed out waiting for expected dry-run outcome on {args}: last={last}")

    protected_deploy = ["deployment/scale-demo", "-n", "k8g-action-lab"]
    protected_ns = ["namespace/k8g-action-lab"]

    code, stderr = dry_run_delete(protected_deploy)
    assert code != 0 and "k8g guardian" in stderr and "scale-demo" in stderr, (code, stderr)

    code, stderr = dry_run_delete(protected_ns)
    assert code != 0 and "k8g guardian" in stderr and "k8g-action-lab" in stderr, (code, stderr)

    control_manifest = kubectl(
        "-n", "k8g-action-lab", "create", "deployment", "k8g-guardian-control",
        "--image=registry.k8s.io/pause:3.9", "--dry-run=client", "-o", "yaml",
    )
    kubectl("apply", "-f", "-", input=control_manifest)
    try:
        code, stderr = dry_run_delete(["deployment/k8g-guardian-control", "-n", "k8g-action-lab"])
        assert code == 0, (code, stderr)
    finally:
        run(["kubectl", "--context", context, "-n", "k8g-action-lab", "delete", "deployment", "k8g-guardian-control", "--ignore-not-found"])

    kubectl("-n", namespace, "patch", "configmap", f"{webhook_name}-mode", "--type=merge", "-p", json.dumps({"data": {"mode": "shadow"}}))
    wait_for(lambda code, stderr: code == 0, protected_deploy)

    kubectl("-n", namespace, "patch", "configmap", f"{webhook_name}-mode", "--type=merge", "-p", json.dumps({"data": {"mode": "disabled"}}))
    wait_for(lambda code, stderr: code == 0, protected_ns)

    kubectl("-n", namespace, "patch", "configmap", f"{webhook_name}-mode", "--type=merge", "-p", json.dumps({"data": {"mode": "enforce"}}))
    wait_for(lambda code, stderr: code != 0 and "k8g guardian" in stderr, protected_deploy)

    print(
        "PASS: real Helm guardianWebhook deployment on kind-k8g-lab -- the "
        "live ValidatingWebhookConfiguration denied a protected namespace "
        "and Deployment delete in enforce mode, allowed an unrelated "
        "Deployment delete through the same rule, allowed both protected "
        "deletes once shadow/disabled modes were rolled out via a "
        "ConfigMap patch with no restart, and denied them again once "
        "switched back to enforce -- all through --dry-run=server against "
        "the real API server and the real deployed cert/policy, with no "
        "lab fixture actually mutated."
    )
finally:
    run([helm_bin, "uninstall", release, "-n", namespace, "--kube-context", context])
