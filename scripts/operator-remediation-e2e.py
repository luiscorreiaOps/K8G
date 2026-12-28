#!/usr/bin/env python3
"""End-to-end test of RemediationPlan execution by the Helm-deployed operator.

Deploys k8g-operator through the chart the way an operator of a real
cluster would: the policy, approver key and executor/verifier kubeconfigs
in a Secret (mounted 0400 with the Pod's fsGroup), the remediation state
on a ReadWriteOnce local PersistentVolume (fsGroup applies to it), the
cluster guard applied, and the API server reached through
the kind node's own address (reachable from this host and from Pods, and
named in the API server certificate) as a declared remote endpoint, so
'init' and the operator name the cluster the same way. A RemediationPlan
then asks for scale-demo 1 -> 2; the operator must draft it, approve it
automatically under the policy, execute it, verify it and record Executed.

Touches only kind-k8g-lab: the k8g-action-lab fixture, a teste-opremed
namespace, one PersistentVolume and one node directory, all removed at
the end.
"""
import json
import os
import pathlib
import shutil
import subprocess
import time

import kindload

os.environ.setdefault("K8G_NO_WELCOME", "1")
root = pathlib.Path(__file__).resolve().parents[1]
os.chdir(root)
assert os.environ.get("KUBECONFIG"), "dedicated lab KUBECONFIG required"
context = "kind-k8g-lab"
node = "k8g-lab-control-plane"
target_ns = "k8g-action-lab"
deployment = "scale-demo"
release_ns = "teste-opremed"
release = "teste-opremed"
pv_name = "teste-opremed-state"
node_dir = "/var/local/teste-opremed-state"
plan_name = "teste-opremed-scale"
kind_bin = os.environ.get("KIND", "kind")
helm_bin = os.environ.get("HELM", "helm")
docker_bin = os.environ.get("DOCKER", "docker")
operator_uid = 65532


def run(args, **kw):
    return subprocess.run(args, text=True, capture_output=True, **kw)


def ok(args, **kw):
    p = run(args, **kw)
    assert p.returncode == 0, f"{args}\nSTDOUT:{p.stdout}\nSTDERR:{p.stderr}"
    return p.stdout


def kubectl(*args, **kw):
    return ok(["kubectl", "--context", context, *args], **kw)


def wait_for(predicate, timeout=120, interval=2):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = predicate()
        if last:
            return last
        time.sleep(interval)
    raise AssertionError(f"timed out; last={last}")


def replicas():
    return int(kubectl("-n", target_ns, "get", f"deployment/{deployment}", "-o", "jsonpath={.spec.replicas}"))


server = json.loads(kubectl("config", "view", "--minify", "--raw", "-o", "json"))["clusters"][0]["cluster"]["server"]
assert server.startswith(("https://127.0.0.1:", "https://localhost:")), "refusing a nonlocal cluster"
assert kubectl("get", "node", node, "-o", "name").strip() == f"node/{node}"

ok(["make", "build", "image"])
kindload.load_image("k8g:dev", "k8g-lab", kind_bin)

creds = json.loads(ok(["python3", "scripts/lab-remediation-setup.py"]))
assert replicas() == 1, "fixture must start at one replica"
node_ip = ok([docker_bin, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", node]).strip()
endpoint = f"{node_ip}:6443"
for key in ("executorKubeconfig", "verifierKubeconfig"):
    path = pathlib.Path(creds[key])
    cfg = json.loads(path.read_text())
    for c in cfg["clusters"]:
        c["cluster"]["server"] = f"https://{endpoint}"
    path.write_text(json.dumps(cfg) + "\n")
run_dir = root / ".cache/lab" / f"teste-opremed-{int(time.time())}"
run_dir.mkdir(mode=0o700)
authority = run_dir / "authority"
init = json.loads(ok([
    "./bin/k8g", "lab-remediate", "init", "--enable-lab",
    "--directory", str(authority), "--namespace", target_ns,
    "--target", f"Deployment/{deployment}:scale:1:2",
    "--auto-remediate", f"Deployment/{deployment}:scale",
    "--auto-cooldown", "1m", "--auto-budget-window", "1h", "--auto-budget-max", "1",
    "--allow-remote-endpoint", endpoint,
    "--executor-kubeconfig", creds["executorKubeconfig"],
    "--verifier-kubeconfig", creds["verifierKubeconfig"],
]))
policy = json.loads(pathlib.Path(init["policy"]).read_text())
state_dir = policy["stateDirectory"]
guard = init.get("clusterGuard") or str(authority / "cluster-guard.yaml")


try:
    kubectl("apply", "-f", guard)
    kubectl("create", "namespace", release_ns)
    secret_files = {
        "policy.json": pathlib.Path(init["policy"]).read_text(),
        "approver-key.json": pathlib.Path(init["signingKey"]).read_text(),
        "executor.kubeconfig": pathlib.Path(creds["executorKubeconfig"]).read_text(),
        "verifier.kubeconfig": pathlib.Path(creds["verifierKubeconfig"]).read_text(),
    }
    secret_dir = run_dir / "secret"
    secret_dir.mkdir(mode=0o700)
    args = []
    for name, content in secret_files.items():
        p = secret_dir / name
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(content)
        args += ["--from-file", f"{name}={p}"]
    kubectl("-n", release_ns, "create", "secret", "generic", "teste-opremed-authority", *args)

    # The state 'init' created, copied to a node directory owned by the
    # operator's UID, as a restored or migrated volume would be.
    ok([docker_bin, "exec", node, "mkdir", "-p", node_dir])
    ok([docker_bin, "cp", f"{state_dir}/.", f"{node}:{node_dir}"])
    ok([docker_bin, "exec", node, "chown", "-R", f"{operator_uid}:{operator_uid}", node_dir])
    ok([docker_bin, "exec", node, "chmod", "700", node_dir])
    kubectl("apply", "-f", "-", input=json.dumps({
        "apiVersion": "v1", "kind": "PersistentVolume",
        "metadata": {"name": pv_name},
        "spec": {
            "capacity": {"storage": "16Mi"}, "accessModes": ["ReadWriteOnce"],
            "persistentVolumeReclaimPolicy": "Retain", "storageClassName": pv_name,
            "local": {"path": node_dir},
            "nodeAffinity": {"required": {"nodeSelectorTerms": [{"matchExpressions": [
                {"key": "kubernetes.io/hostname", "operator": "In", "values": [node]}]}]}},
        },
    }))
    kubectl("-n", release_ns, "apply", "-f", "-", input=json.dumps({
        "apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {"name": pv_name},
        "spec": {"accessModes": ["ReadWriteOnce"], "storageClassName": pv_name, "volumeName": pv_name,
                 "resources": {"requests": {"storage": "16Mi"}}},
    }))

    ok([
        helm_bin, "upgrade", "--install", release, "charts/k8g", "-n", release_ns,
        "--kube-context", context,
        "--set", "operator.enabled=true",
        "--set", "operator.remediation.enabled=true",
        "--set", "operator.remediation.existingSecret=teste-opremed-authority",
        "--set", f"operator.remediation.remoteEndpoint={endpoint}",
        "--set", f"operator.remediation.statePVC.existingClaim={pv_name}",
        "--set", f"operator.remediation.statePVC.mountPath={state_dir}",
        "--set", "operator.auditSink.required=off",
        "--set", "operator.clusterGuard.required=on",
        "--wait", "--timeout", "120s",
    ])
    operator_deployment = f"{release}-k8g-operator"
    kubectl("-n", release_ns, "rollout", "status", f"deployment/{operator_deployment}", "--timeout=120s")
    strategy = kubectl("-n", release_ns, "get", f"deployment/{operator_deployment}", "-o", "jsonpath={.spec.strategy.type}")
    assert strategy == "Recreate", f"a Deployment holding a ReadWriteOnce volume must Recreate, got {strategy}"

    kubectl("-n", target_ns, "apply", "-f", "-", input=json.dumps({
        "apiVersion": "k8g.io/v1alpha1", "kind": "RemediationPlan",
        "metadata": {"name": plan_name},
        "spec": {"target": {"namespace": target_ns, "kind": "Deployment", "name": deployment},
                 "operation": "scale-up", "replicas": 2},
    }))

    def phase():
        status = json.loads(kubectl("-n", target_ns, "get", "remediationplan", plan_name, "-o", "json")).get("status", {})
        return status if status.get("phase") in ("Executed", "Failed", "Rejected") else None

    status = wait_for(phase, timeout=180, interval=3)
    logs = run(["kubectl", "--context", context, "-n", release_ns, "logs", f"deployment/{operator_deployment}", "--tail=40"]).stdout
    assert status["phase"] == "Executed", f"{status}\n--- operator log ---\n{logs}"
    assert replicas() == 2, "the plan reported Executed but the live target did not reach two replicas"

    # A second plan for the same target inside the cooldown is refused by
    # the durable state. The target is put back at one replica first, so
    # the plan is a real change and only the cooldown can stop it.
    kubectl("-n", target_ns, "scale", f"deployment/{deployment}", "--replicas=1")
    wait_for(lambda: replicas() == 1 or None, timeout=60, interval=2)
    kubectl("-n", target_ns, "apply", "-f", "-", input=json.dumps({
        "apiVersion": "k8g.io/v1alpha1", "kind": "RemediationPlan",
        "metadata": {"name": plan_name + "-again"},
        "spec": {"target": {"namespace": target_ns, "kind": "Deployment", "name": deployment},
                 "operation": "scale-up", "replicas": 2},
    }))
    again = wait_for(lambda: (lambda s: s if s.get("phase") else None)(
        json.loads(kubectl("-n", target_ns, "get", "remediationplan", plan_name + "-again", "-o", "json")).get("status", {})),
        timeout=120, interval=3)
    assert again["phase"] == "Rejected" and "cooldown has not elapsed" in again.get("message", ""), \
        f"a second plan inside the cooldown was not refused by the cooldown: {again}"
    assert replicas() == 1, "a plan refused by the cooldown changed the target"

    print(
        "PASS: Helm-deployed k8g-operator with remediation on kind-k8g-lab -- "
        "policy, key and kubeconfigs read from a 0400 Secret mount with fsGroup, "
        "state from a ReadWriteOnce local volume, cluster guard enforced, "
        f"a RemediationPlan scaled scale-demo 1->2 through {endpoint} "
        "and recorded Executed, and a second real change inside the cooldown was Rejected by it."
    )
except BaseException:
    # What the operator Pod said, before everything is removed.
    for args in (["get", "pods,pvc,events", "-o", "wide"], ["describe", "pods"], ["logs", "-l", "app.kubernetes.io/name=teste-opremed-k8g-operator", "--tail=60", "--all-containers"]):
        print(run(["kubectl", "--context", context, "-n", release_ns, *args]).stdout[-6000:])
    raise
finally:
    run(["kubectl", "--context", context, "-n", target_ns, "delete", "remediationplan", plan_name, plan_name + "-again", "--ignore-not-found"])
    run([helm_bin, "uninstall", release, "-n", release_ns, "--kube-context", context, "--wait"])
    run(["kubectl", "--context", context, "delete", "namespace", release_ns, "--ignore-not-found", "--wait=true", "--timeout=120s"])
    run(["kubectl", "--context", context, "delete", "pv", pv_name, "--ignore-not-found"])
    run([docker_bin, "exec", node, "rm", "-rf", node_dir])
    run(["kubectl", "--context", context, "delete", "-f", guard, "--ignore-not-found"])
    run(["kubectl", "--context", context, "-n", target_ns, "scale", f"deployment/{deployment}", "--replicas=1"])
    shutil.rmtree(run_dir, ignore_errors=True)
    shutil.rmtree(pathlib.Path(creds["executorKubeconfig"]).parent, ignore_errors=True)
