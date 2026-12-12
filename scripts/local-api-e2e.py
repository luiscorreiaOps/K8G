#!/usr/bin/env python3
"""Real end-to-end validation of the Helm API mode against kind-k8g-lab.

Builds the image, loads it into the dedicated kind node, deploys a private
loopback-only API token Secret and the chart's API-mode Deployment, then
exercises the authenticated read-only routes through a port-forward. Never
targets any other cluster or namespace, and never reaches an execution route
because none exists.
"""
import json
import os
import pathlib
import subprocess
import time
import urllib.error
import urllib.request

root = pathlib.Path(__file__).resolve().parents[1]
os.chdir(root)
assert os.environ.get("KUBECONFIG"), "dedicated lab KUBECONFIG required"
context = "kind-k8g-lab"
namespace = "demo"
release = "k8g-api-e2e"
secret_name = "k8g-api-token-e2e"
token_path = root / ".cache/lab" / f"{secret_name}.json"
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

token_path.unlink(missing_ok=True)
ok(["./bin/k8g", "api-token", "--file", str(token_path)])
run(["kubectl", "--context", context, "-n", namespace, "delete", "secret", secret_name, "--ignore-not-found"])
kubectl("-n", namespace, "create", "secret", "generic", secret_name, f"--from-file=token.json={token_path}")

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
    "mode=api",
    f"--set=api.existingSecret={secret_name}",
    # The plan endpoint requires complete coverage, including every
    # cluster-scoped resource internal/collect/kubernetes.
    # ClusterScopedResources always collects (Nodes, PersistentVolumes,
    # StorageClasses, ClusterRoles, ClusterRoleBindings) -- all three
    # opt-in RBAC flags are required together, not just nodeInsight.
    "--set=nodeInsight.enabled=true",
    "--set=storageInsight.enabled=true",
    "--set=rbacInsight.enabled=true",
    "--wait",
    "--timeout",
    "90s",
)

deployment = f"{release}-k8g"
pf = subprocess.Popen(
    ["kubectl", "--context", context, "-n", namespace, "port-forward", f"deployment/{deployment}", "0:8099"],
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    text=True,
)
try:
    port = None
    deadline = time.time() + 15
    while time.time() < deadline:
        line = pf.stdout.readline()
        if "Forwarding from 127.0.0.1" in line:
            port = int(line.strip().split(":")[-1].split()[0])
            break
    assert port, "port-forward never became ready"

    token = json.loads(token_path.read_text())["token"]

    def call(path, method="GET", body=None, auth=True, retry_budget=True):
        req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method)
        if auth:
            req.add_header("Authorization", f"Bearer {token}")
        if body is not None:
            req.data = json.dumps(body).encode()
            req.add_header("Content-Type", "application/json")
        for attempt in range(6):
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    return r.status, json.loads(r.read())
            except urllib.error.HTTPError as e:
                status, parsed = e.code, json.loads(e.read())
                if retry_budget and status == 429 and attempt < 5:
                    time.sleep(1)
                    continue
                return status, parsed
        return status, parsed

    status, _ = call("/healthz", auth=False)
    assert status == 401, f"unauthenticated healthz: {status}"

    status, body = call("/healthz")
    assert status == 200 and body["status"] == "ready", (status, body)

    status, body = call("/v1/capabilities")
    assert status == 200 and body["readOnly"] is True and body["execution"] is False, body
    assert not any("execute" in r.lower() or "approve" in r.lower() for r in body["routes"])

    status, body = call("/v1/scan")
    assert status == 200, (status, body.get("error"))
    incomplete = [entry for entry in body["coverage"] if entry["status"] != "complete"]
    assert body["status"] == "complete" and not incomplete and "findings" in body, (
        body["status"], incomplete
    )
    assert any(
        entry["resource"] == "/v1, Resource=nodes" and entry["objects"] > 0
        for entry in body["coverage"]
    ), "scan did not collect the lab Node"

    status, body = call("/v1/incidents")
    assert status == 200 and "incidents" in body, body

    status, body = call("/v1/plan", "POST", {"target": "deployment/checkout", "replicas": 2})
    assert status == 200 and body["execution"] == "not-authorized", body

    for path in ("/v1/execute", "/v1/approve", "/v1/apply"):
        for method in ("GET", "POST"):
            status, _ = call(path, method, {} if method == "POST" else None)
            assert status == 404, f"{method} {path} unexpectedly reachable: {status}"

    print(
        "PASS: real Helm API deployment on kind-k8g-lab — authenticated "
        "read-only scan/incidents/plan/capabilities succeeded, unauthenticated "
        "and execution/approval routes were rejected."
    )
finally:
    pf.terminate()
    pf.wait(timeout=10)
    run([helm_bin, "uninstall", release, "-n", namespace, "--kube-context", context])
    run(["kubectl", "--context", context, "-n", namespace, "delete", "secret", secret_name, "--ignore-not-found"])
