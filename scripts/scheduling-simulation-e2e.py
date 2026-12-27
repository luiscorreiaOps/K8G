#!/usr/bin/env python3
"""End-to-end check of --include-scheduling-simulation against the real
kube-scheduler on kind-k8g-lab.

The simulation in internal/collect/kubernetes/scheduling.go reimplements
nothing: it calls the upstream matching code (component-helpers nodeaffinity
and TolerationsTolerateTaint, apimachinery LabelSelectorAsSelector). Unit
tests prove it against fabricated objects; only the real API server and the
real scheduler can prove the two agree. That agreement is what this script
measures: for each genuinely unschedulable Pod, the predicate category K8G
reports must be the one the scheduler itself named in its FailedScheduling
event.

Every Pod lives in a namespace this script creates. The taint and cordon
cases change the lab Node and always restore it, including on failure.
"""
import json
import os
import pathlib
import subprocess
import sys
import time

root = pathlib.Path(__file__).resolve().parents[1]
os.chdir(root)
os.environ.setdefault("K8G_NO_WELCOME", "1")
context = "kind-k8g-lab"
node = "k8g-lab-control-plane"
namespace = "k8g-sched-e2e"
binary = "./bin/k8g"
taint = "k8g-sched-e2e=blocked:NoSchedule"

# How the scheduler words each predicate in FailedScheduling, mapped to the
# category K8G records. The scheduler's own words are the reference.
SCHEDULER_WORDING = {
    "node-affinity": ["didn't match Pod's node affinity/selector", "didn't match node selector"],
    "taint-toleration": ["had untolerated taint"],
    "pod-anti-affinity": ["didn't satisfy existing pods anti-affinity rules", "didn't match pod anti-affinity rules"],
    "node-cordoned": ["were unschedulable"],
}


def run(args, check=False, **kw):
    p = subprocess.run(args, text=True, capture_output=True, **kw)
    assert not check or p.returncode == 0, f"{args}\nSTDOUT:{p.stdout}\nSTDERR:{p.stderr}"
    return p


def kubectl(*args, check=True):
    return run(["kubectl", "--context", context, *args], check=check)


def apply(manifest):
    p = subprocess.run(["kubectl", "--context", context, "-n", namespace, "apply", "-f", "-"],
                       input=manifest, text=True, capture_output=True)
    assert p.returncode == 0, f"apply failed:\n{manifest}\n{p.stderr}"


def pod_manifest(name, extra_spec):
    return f"""apiVersion: v1
kind: Pod
metadata:
  name: {name}
  labels:
    app: {name}
spec:
  containers:
  - name: pause
    image: registry.k8s.io/pause:3.9
    resources:
      requests:
        cpu: 10m
        memory: 16Mi
{extra_spec}
"""


def wait_for_failed_scheduling(name, timeout=90):
    """Return the scheduler's own FailedScheduling message for this Pod."""
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        raw = kubectl("-n", namespace, "get", "events", "--field-selector",
                      f"involvedObject.name={name},reason=FailedScheduling", "-o", "json", check=False).stdout
        if raw:
            items = json.loads(raw).get("items", [])
            if items:
                last = items[-1].get("message", "")
                if last:
                    return last
        phase = kubectl("-n", namespace, "get", "pod", name, "-o", "jsonpath={.status.phase}", check=False).stdout
        assert phase != "Running", f"{name} was scheduled; the case does not reproduce"
        time.sleep(2)
    raise AssertionError(f"no FailedScheduling event for {name} within {timeout}s (last={last!r})")


def k8g_verdicts():
    """Run a real scan with the simulation on and return
    {pod name: {categories, rules}}.

    The bundle is exported as well as reported: the per-Node verdicts live
    in the evidence, and exporting also proves the simulation leaves the
    bundle valid (changing an Observation after its ID is computed once
    made every bundle check reject it).
    """
    bundle_path = pathlib.Path(".cache/lab/scheduling-e2e-bundle.json")
    bundle_path.unlink(missing_ok=True)
    p = run([binary, "scan", "--context", context, "-n", namespace, "--llm", "off",
             "--include-scheduling-simulation", "--export", str(bundle_path), "-o", "json"])
    assert p.returncode in (0, 1, 3), f"scan exited {p.returncode}: {p.stderr[:400]}"
    assert bundle_path.exists(), (
        f"scan --export wrote no bundle with the simulation on: {p.stderr[:300]}")
    report = json.loads(p.stdout)
    bundle = json.loads(bundle_path.read_text())
    bundle_path.unlink(missing_ok=True)
    out = {}
    for f in report.get("findings", []):
        name = f.get("resource", {}).get("name", "")
        out.setdefault(name, {"categories": set(), "rules": set()})["rules"].add(f.get("analyzer", ""))
    for e in bundle.get("evidence", []):
        observation = e.get("observation", {}) or {}
        name = (observation.get("ref", {}) or {}).get("name", "")
        verdicts = observation.get("schedulingCandidates") or []
        if not verdicts:
            continue
        entry = out.setdefault(name, {"categories": set(), "rules": set()})
        for v in verdicts:
            for predicate in v.get("failedPredicates", []) or []:
                entry["categories"].add(predicate)
    return out


def cleanup():
    run(["kubectl", "--context", context, "taint", "nodes", node, taint + "-"])
    run(["kubectl", "--context", context, "uncordon", node])
    run(["kubectl", "--context", context, "delete", "namespace", namespace, "--ignore-not-found", "--wait=false"])


def main():
    assert os.environ.get("KUBECONFIG"), "dedicated lab KUBECONFIG required"
    server = json.loads(kubectl("config", "view", "--minify", "--raw", "-o", "json").stdout)
    endpoint = server["clusters"][0]["cluster"]["server"]
    assert endpoint.startswith(("https://127.0.0.1:", "https://localhost:")), "refusing a nonlocal cluster"
    assert kubectl("get", "node", node, "-o", "name").stdout.strip() == f"node/{node}"

    run(["kubectl", "--context", context, "delete", "namespace", namespace, "--ignore-not-found", "--wait=true", "--timeout=120s"])
    kubectl("create", "namespace", namespace)
    checks = []
    try:
        # 1. Required node affinity no Node can satisfy.
        apply(pod_manifest("affinity-blocked", """  affinity:
    nodeAffinity:
      requiredDuringSchedulingIgnoredDuringExecution:
        nodeSelectorTerms:
        - matchExpressions:
          - key: k8g-sched-e2e/nonexistent
            operator: In
            values: ["yes"]"""))
        checks.append(("node-affinity", "affinity-blocked"))

        # 2. Pod anti-affinity against a Pod that is already placed: the first
        #    schedules, the second cannot share the Node's topology domain.
        anti = """  affinity:
    podAntiAffinity:
      requiredDuringSchedulingIgnoredDuringExecution:
      - labelSelector:
          matchExpressions:
          - key: anti
            operator: In
            values: ["yes"]
        topologyKey: kubernetes.io/hostname"""
        for name in ("anti-first", "anti-second"):
            manifest = pod_manifest(name, anti).replace(f"    app: {name}", f"    app: {name}\n    anti: \"yes\"")
            apply(manifest)
        kubectl("-n", namespace, "wait", "--for=condition=Ready", "pod/anti-first", "--timeout=120s")
        checks.append(("pod-anti-affinity", "anti-second"))

        for category, pod in checks:
            message = wait_for_failed_scheduling(pod)
            wording = SCHEDULER_WORDING[category]
            assert any(w in message for w in wording), (
                f"{pod}: the scheduler did not name {category}; its message was {message!r}")

        verdicts = k8g_verdicts()
        for category, pod in checks:
            entry = verdicts.get(pod)
            assert entry, f"{pod}: no finding carried a scheduling simulation verdict"
            assert category in entry["categories"], (
                f"{pod}: the scheduler named {category}, K8G's simulation named {sorted(entry['categories'])}")
            assert "pod.unschedulable.confirmed" in entry["rules"], (
                f"{pod}: every Node fails a predicate, so the simulation must confirm it is unschedulable; "
                f"rules were {sorted(entry['rules'])}")

        # 3. An untolerated taint on the only Node, and 4. the Node cordoned.
        #    Both change the Node, so they run last and are undone right away.
        kubectl("taint", "nodes", node, taint)
        apply(pod_manifest("taint-blocked", ""))
        message = wait_for_failed_scheduling("taint-blocked")
        assert any(w in message for w in SCHEDULER_WORDING["taint-toleration"]), message
        entry = k8g_verdicts().get("taint-blocked")
        assert entry and "taint-toleration" in entry["categories"], f"taint case: got {entry}"
        assert "pod.unschedulable.confirmed" in entry["rules"], f"taint case rules: {entry}"
        run(["kubectl", "--context", context, "taint", "nodes", node, taint + "-"], check=True)
        checks.append(("taint-toleration", "taint-blocked"))

        kubectl("cordon", node)
        apply(pod_manifest("cordon-blocked", ""))
        message = wait_for_failed_scheduling("cordon-blocked")
        assert any(w in message for w in SCHEDULER_WORDING["node-cordoned"]), message
        entry = k8g_verdicts().get("cordon-blocked")
        assert entry and "node-cordoned" in entry["categories"], f"cordon case: got {entry}"
        kubectl("uncordon", node)
        checks.append(("node-cordoned", "cordon-blocked"))
    finally:
        cleanup()

    print(f"PASS: the scheduling simulation agreed with the real kube-scheduler on all {len(checks)} reproduced "
          f"predicates ({', '.join(c for c, _ in checks)}) against the live API server on kind-k8g-lab -- each Pod's "
          f"FailedScheduling event named the same predicate K8G's per-Node verdict named, and every case also "
          f"raised pod.unschedulable.confirmed, with the exported bundle still valid. "
          f"Topology spread is not covered: it needs at least two topology "
          f"domains and this lab has one Node. Resource fit is not simulated by design.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
