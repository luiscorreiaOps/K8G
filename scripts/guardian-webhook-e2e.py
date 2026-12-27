#!/usr/bin/env python3
"""End-to-end test of the chart's guardianWebhook on kind-k8g-lab.

Installs the chart with guardianWebhook.enabled=true and sends deletes with
`--dry-run=server`, so requests pass the real admission chain without
changing lab fixtures. Covers enforce (protected delete denied, unrelated
delete allowed), shadow and disabled (both allow), the return to enforce,
and a GuardianPolicy object as the policy source (policyCRD).
"""
import json
import os
import pathlib
import subprocess
import time

import kindload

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

ok(["make", "image"])
kindload.load_image("k8g:dev", "k8g-lab", kind_bin)

# The chart's default guardianWebhook.policy protects these lab objects.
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
    "--set",
    "guardianWebhook.mode=enforce",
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

    # A mounted ConfigMap reaches the Pod after the kubelet sync period plus
    # its cache delay; on a loaded runner that exceeds 90s.
    def wait_for(predicate, args, timeout=180, interval=3):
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

    # Phase 2: a GuardianPolicy object as the policy source (policyCRD); the
    # operator's status and the webhook's enforcement read the same object.
    # The protected ConfigMap lives outside the release namespace: the
    # webhook's namespaceSelector never sends the release namespace, which a
    # same-named ConfigMap there proves below.
    cm_namespace = "k8g-guardian-e2e"
    crd_policy_manifest = {
        "apiVersion": "guardian.k8g.io/v1alpha1",
        "kind": "GuardianPolicy",
        "metadata": {"name": "e2e-default", "namespace": namespace},
        "spec": {
            "version": "crd-e2e-1",
            "rules": [{
                "name": "deny-crd-protected-configmap-delete",
                "apiGroups": [""],
                "resources": ["configmaps"],
                "operations": ["DELETE"],
                "namespaces": [cm_namespace, namespace],
                "names": ["k8g-guardian-crd-protected"],
                "reason": "k8g guardian (CRD policy): this configmap is protected",
            }],
        },
    }
    kubectl("apply", "-f", "-", input=json.dumps(crd_policy_manifest))

    # guardianWebhook.rules decides which requests reach the webhook at all.
    # The defaults cover only namespace and deployment deletes, so configmap
    # deletes must be added for the CRD policy's rule to see them.
    crd_vwc_rules = json.dumps([
        {"apiGroups": [""], "apiVersions": ["v1"], "operations": ["DELETE"], "resources": ["namespaces"]},
        {"apiGroups": ["apps"], "apiVersions": ["v1"], "operations": ["DELETE"], "resources": ["deployments"]},
        {"apiGroups": [""], "apiVersions": ["v1"], "operations": ["DELETE"], "resources": ["configmaps"]},
    ])

    helm(
        "upgrade", "--install", release, "charts/k8g", "-n", namespace,
        "--kube-context", context,
        "--set", "guardianWebhook.enabled=true",
        "--set", "guardianWebhook.mode=enforce",
        "--set-json", f"guardianWebhook.rules={crd_vwc_rules}",
        "--set", "guardianWebhook.policyCRD.enabled=true",
        "--set", f"guardianWebhook.policyCRD.namespace={namespace}",
        "--set", "guardianWebhook.policyCRD.name=e2e-default",
        "--set", "operator.enabled=true",
        "--wait", "--timeout", "90s",
    )
    kubectl("-n", namespace, "rollout", "status", f"deployment/{deployment}", "--timeout=60s")
    operator_deployment = f"{release}-k8g-operator"
    kubectl("-n", namespace, "rollout", "status", f"deployment/{operator_deployment}", "--timeout=60s")

    # An earlier run stopped by a failure can leave this namespace and the
    # ConfigMap behind; the run that follows must still start from a known
    # state, so both go before anything is created. The namespace delete waits,
    # because a terminating namespace cannot be recreated.
    run(["kubectl", "--context", context, "delete", "namespace", cm_namespace, "--ignore-not-found", "--wait=true", "--timeout=120s"])
    kubectl("create", "namespace", cm_namespace)
    run(["kubectl", "--context", context, "-n", namespace, "delete", "configmap", "k8g-guardian-crd-protected", "--ignore-not-found"])
    kubectl("-n", cm_namespace, "create", "configmap", "k8g-guardian-crd-protected", "--from-literal=x=1")
    kubectl("-n", namespace, "create", "configmap", "k8g-guardian-crd-protected", "--from-literal=x=1")
    try:
        protected_cm = ["configmap/k8g-guardian-crd-protected", "-n", cm_namespace]
        release_ns_cm = ["configmap/k8g-guardian-crd-protected", "-n", namespace]

        def get_status():
            raw = kubectl("-n", namespace, "get", "guardianpolicy", "e2e-default", "-o", "json")
            return json.loads(raw).get("status", {})

        def wait_for_status(predicate, timeout=60, interval=2):
            deadline = time.time() + timeout
            last = {}
            while time.time() < deadline:
                last = get_status()
                if predicate(last):
                    return last
                time.sleep(interval)
            raise AssertionError(f"timed out waiting for expected GuardianPolicy status: last={last}")

        wait_for(lambda code, stderr: code != 0 and "protected" in stderr, protected_cm)
        code, stderr = dry_run_delete(release_ns_cm)
        assert code == 0, ("the release namespace must never reach the webhook", code, stderr)

        # The CRD policy replaces the default one, so the default's protected
        # namespace is no longer denied.
        code, stderr = dry_run_delete(protected_ns)
        assert code == 0, ("CRD-sourced policy must REPLACE the default, not add to it", code, stderr)

        status = wait_for_status(lambda s: s.get("observedGeneration"))
        assert status.get("valid") is True and status.get("ruleCount") == 1, status

        # Last known good: after the object becomes invalid, the webhook keeps
        # enforcing the previous policy instead of falling back to the default
        # (which would deny deleting k8g-action-lab).
        kubectl(
            "-n", namespace, "patch", "guardianpolicy", "e2e-default", "--type=merge",
            "-p", json.dumps({"spec": {"rules": [{"name": "broken", "resources": [], "operations": [], "reason": ""}]}}),
        )
        wait_for_status(lambda s: s.get("valid") is False)

        code, stderr = dry_run_delete(protected_cm)
        assert code != 0 and "protected" in stderr, ("sticky fallback lost the last-known-good CRD policy", code, stderr)
        code, stderr = dry_run_delete(protected_ns)
        assert code == 0, ("sticky fallback must not silently widen enforcement to DefaultPolicy", code, stderr)
    finally:
        run(["kubectl", "--context", context, "-n", namespace, "delete", "configmap", "k8g-guardian-crd-protected", "--ignore-not-found"])
        run(["kubectl", "--context", context, "delete", "namespace", cm_namespace, "--ignore-not-found", "--wait=false"])
        run(["kubectl", "--context", context, "-n", namespace, "delete", "guardianpolicy", "e2e-default", "--ignore-not-found"])

    print(
        "PASS: real Helm guardianWebhook deployment on kind-k8g-lab -- the "
        "live ValidatingWebhookConfiguration denied a protected namespace "
        "and Deployment delete in enforce mode, allowed an unrelated "
        "Deployment delete through the same rule, allowed both protected "
        "deletes once shadow/disabled modes were rolled out via a "
        "ConfigMap patch with no restart, and denied them again once "
        "switched back to enforce; then, with guardianWebhook.policyCRD "
        "and operator both enabled, the webhook enforced a GuardianPolicy "
        "CRD object's own rules (replacing, not adding to, the chart "
        "default), the operator's Status on that same object reported "
        "valid, and breaking the object's Spec in place kept the webhook "
        "enforcing the last known-good policy (never silently reverting "
        "to DefaultPolicy) while the operator's Status independently "
        "flipped to invalid -- all through --dry-run=server against the "
        "real API server, with no lab fixture actually mutated."
    )
finally:
    run([helm_bin, "uninstall", release, "-n", namespace, "--kube-context", context])
