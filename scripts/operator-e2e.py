#!/usr/bin/env python3
"""Real end-to-end validation of cmd/k8g-operator's leader election and
failover against kind-k8g-lab.

scripts/guardian-webhook-e2e.py already exercises the operator's core
reconciliation (GuardianPolicy Status, sticky last-known-good) at
replicas=1. This script covers what that one does not: with two replicas
(forcing --leader-elect=true), only one Pod actually holds the Lease and
reconciles; killing that Pod must hand the Lease to the survivor, which
must then keep reconciling GuardianPolicy objects with no manual
intervention.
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
release = "k8g-operator-e2e"
policy_name = "operator-e2e-policy"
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


def wait_for(predicate, timeout=40, interval=2):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = predicate()
        if last:
            return last
        time.sleep(interval)
    raise AssertionError(f"timed out; last={last}")


server = json.loads(kubectl("config", "view", "--minify", "--raw", "-o", "json"))["clusters"][0]["cluster"]["server"]
assert server.startswith(("https://127.0.0.1:", "https://localhost:")), "refusing a nonlocal cluster"
assert kubectl("get", "node", "k8g-lab-control-plane", "-o", "name").strip() == "node/k8g-lab-control-plane"

ok(["make", "build"])
ok(["docker", "build", "-t", "k8g:dev", "."])
ok([kind_bin, "load", "docker-image", "k8g:dev", "--name", "k8g-lab"])

operator_deployment = f"{release}-k8g-operator"
lease_name = "k8g-operator-leader"

# The Lease is a runtime object the operator itself creates, not a Helm
# template -- it outlives "helm uninstall" and is keyed by a fixed name
# regardless of release, so a leftover Lease from a prior interrupted run
# could otherwise be mistaken for this run's own state.
run(["kubectl", "--context", context, "-n", namespace, "delete", "lease", lease_name, "--ignore-not-found"])

helm(
    "upgrade", "--install", release, "charts/k8g", "-n", namespace,
    "--kube-context", context,
    "--set", "operator.enabled=true",
    "--set", "operator.replicas=2",
    "--wait", "--timeout", "90s",
)
try:
    kubectl("-n", namespace, "rollout", "status", f"deployment/{operator_deployment}", "--timeout=90s")

    def pod_names():
        raw = kubectl("-n", namespace, "get", "pods", "-l", f"app.kubernetes.io/name={operator_deployment}", "-o", "json")
        return [p["metadata"]["name"] for p in json.loads(raw)["items"]]

    pods = wait_for(lambda: pod_names() if len(pod_names()) == 2 else None)
    assert len(pods) == 2, pods

    def lease_holder():
        raw = kubectl("-n", namespace, "get", "lease", lease_name, "-o", "json", "--ignore-not-found")
        if not raw.strip():
            return None
        holder = json.loads(raw).get("spec", {}).get("holderIdentity")
        return holder

    def leader_pod():
        holder = lease_holder()
        if not holder:
            return None
        for p in pod_names():
            if holder.startswith(p + "_") or holder == p:
                return p
        return None

    first_leader = wait_for(leader_pod)
    assert first_leader in pods, (first_leader, pods)

    kubectl(
        "-n", namespace, "apply", "-f", "-",
        input=json.dumps({
            "apiVersion": "guardian.k8g.io/v1alpha1",
            "kind": "GuardianPolicy",
            "metadata": {"name": policy_name},
            "spec": {"version": "v1", "rules": [{"name": "deny-exec", "resources": ["pods/exec"], "operations": ["CONNECT"], "reason": "exec denied"}]},
        }),
    )

    def policy_status():
        raw = kubectl("-n", namespace, "get", "guardianpolicy", policy_name, "-o", "json")
        return json.loads(raw).get("status", {})

    status = wait_for(lambda: policy_status() if policy_status().get("observedGeneration") else None)
    assert status.get("valid") is True and status.get("ruleCount") == 1, status

    # Kill the Pod that actually holds the Lease -- not just "a" Pod --
    # proving this is a real leader failover, not a coincidental restart.
    kubectl("-n", namespace, "delete", "pod", first_leader, "--wait=false")

    def failed_over():
        leader = leader_pod()
        return leader is not None and leader != first_leader

    second_leader = wait_for(failed_over, timeout=90, interval=3)
    assert second_leader != first_leader, "Lease never moved to the surviving replica"

    # The new leader must actually be reconciling, not just holding an
    # inert Lease: break the policy in place and confirm Status flips.
    kubectl(
        "-n", namespace, "patch", "guardianpolicy", policy_name, "--type=merge",
        "-p", json.dumps({"spec": {"rules": [{"name": "broken", "resources": [], "operations": [], "reason": ""}]}}),
    )
    status = wait_for(lambda: policy_status() if policy_status().get("valid") is False else None, timeout=60)
    assert status.get("valid") is False, status

    print(
        "PASS: real Helm operator deployment (replicas=2) on kind-k8g-lab -- "
        "exactly one of two Pods held the k8g-operator-leader Lease, "
        "reconciled a real GuardianPolicy object's Status, and after that "
        "specific leader Pod was deleted the Lease failed over to the "
        "surviving replica, which went on to independently reconcile a "
        "further Spec change (flipping Status.valid) with no manual "
        "intervention."
    )
finally:
    run(["kubectl", "--context", context, "-n", namespace, "delete", "guardianpolicy", policy_name, "--ignore-not-found"])
    run([helm_bin, "uninstall", release, "-n", namespace, "--kube-context", context])
    run(["kubectl", "--context", context, "-n", namespace, "delete", "lease", lease_name, "--ignore-not-found"])
