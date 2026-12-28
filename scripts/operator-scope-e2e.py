#!/usr/bin/env python3
"""End-to-end test that operator.namespace limits what the operator can read.

With operator.namespace set, the chart grants the collection reads as a Role
in that namespace only. On kind-k8g-lab this installs the operator so, asks
the API server what its ServiceAccount may do (list Pods in the namespace:
yes; anywhere else: no), and runs a real Investigation, which must complete
with that Role alone: no read the collector needs is missing.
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
release = "k8g-opscope-e2e"
investigation = "operator-scope-e2e"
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


def can_i(verb, resource, ns, sa):
    p = run(["kubectl", "--context", context, "auth", "can-i", verb, resource, "-n", ns, f"--as=system:serviceaccount:{namespace}:{sa}"])
    return p.stdout.strip() == "yes"


server = json.loads(kubectl("config", "view", "--minify", "--raw", "-o", "json"))["clusters"][0]["cluster"]["server"]
assert server.startswith(("https://127.0.0.1:", "https://localhost:")), "refusing a nonlocal cluster"
assert kubectl("get", "node", "k8g-lab-control-plane", "-o", "name").strip() == "node/k8g-lab-control-plane"

ok(["make", "image"])
kindload.load_image("k8g:dev", "k8g-lab", kind_bin)

operator = f"{release}-k8g-operator"
try:
    ok([helm_bin, "upgrade", "--install", release, "charts/k8g", "-n", namespace, "--kube-context", context,
        "--set", "operator.enabled=true", "--set", f"operator.namespace={namespace}"])
    kubectl("-n", namespace, "rollout", "status", f"deployment/{operator}", "--timeout=120s")

    assert can_i("list", "pods", namespace, operator), "the operator cannot list Pods in its namespace"
    for other in ("kube-system", "default"):
        assert not can_i("list", "pods", other, operator), f"the operator can still list Pods in {other}"
        assert not can_i("list", "deployments.apps", other, operator), f"the operator can still list Deployments in {other}"

    target = json.loads(kubectl("-n", namespace, "get", "deployments", "-o", "json"))["items"]
    assert target, f"no Deployment in {namespace} to investigate"
    name = target[0]["metadata"]["name"]
    manifest = {
        "apiVersion": "k8g.io/v1alpha1", "kind": "Investigation",
        "metadata": {"name": investigation, "namespace": namespace},
        "spec": {"target": {"namespace": namespace, "kind": "Deployment", "name": name}},
    }
    kubectl("apply", "-f", "-", input=json.dumps(manifest))
    status = {}
    deadline = time.time() + 120
    while time.time() < deadline:
        status = json.loads(kubectl("-n", namespace, "get", "investigation", investigation, "-o", "json")).get("status", {})
        if status.get("phase") in ("Completed", "Failed"):
            break
        time.sleep(2)
    assert status.get("phase") == "Completed", status
    logs = kubectl("-n", namespace, "logs", f"deployment/{operator}", "--all-containers")
    assert "forbidden" not in logs.lower(), "the operator hit a forbidden read:\n" + logs[-4000:]
    print(f"PASS: with operator.namespace={namespace} the operator reads Pods and Deployments "
          f"only there (kube-system and default refused by the API server) and a real "
          f"Investigation of deployment/{name} completed with that Role alone.")
finally:
    run(["kubectl", "--context", context, "-n", namespace, "delete", "investigation", investigation, "--ignore-not-found"])
    run([helm_bin, "uninstall", release, "-n", namespace, "--kube-context", context])
    run(["kubectl", "--context", context, "-n", namespace, "delete", "lease", "k8g-operator-leader", "--ignore-not-found"])
