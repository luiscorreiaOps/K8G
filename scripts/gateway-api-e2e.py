#!/usr/bin/env python3
"""End-to-end test of Gateway API collection and analysis on kind-k8g-lab.

Installs a real Gateway API controller (Envoy Gateway, which brings the
CRDs), then creates the states its analyzers exist to report: a Gateway
the controller accepts but cannot program, because a kind cluster assigns
it no address, and an HTTPRoute whose backend Service does not exist. Both
conditions are written by the controller, not by this script.

That is the whole point: K8G reports what the controller recorded and
decides no reachability of its own. A Gateway whose conditions are still
Unknown must produce nothing, and without --include-gateway-api none of
these objects is collected at all.

Everything this script installs is removed at the end.
"""
import json
import os
import pathlib
import subprocess
import sys
import time

os.environ.setdefault("K8G_NO_WELCOME", "1")

root = pathlib.Path(__file__).resolve().parents[1]
os.chdir(root)
assert os.environ.get("KUBECONFIG"), "dedicated lab KUBECONFIG required"
context = "kind-k8g-lab"
namespace = "k8g-gateway-e2e"
helm_bin = os.environ.get("HELM", "helm")
controller_ns = "envoy-gateway-system"
controller_chart = "oci://docker.io/envoyproxy/gateway-helm"
controller_version = "v1.2.6"
gateway_class = "k8g-e2e-eg"


def run(args, **kw):
    return subprocess.run(args, text=True, capture_output=True, **kw)


def ok(args, **kw):
    p = run(args, **kw)
    assert p.returncode == 0, f"{args}\nSTDOUT:{p.stdout[-600:]}\nSTDERR:{p.stderr[-600:]}"
    return p.stdout


def kubectl(*args, **kw):
    return ok(["kubectl", "--context", context, *args], **kw)


def apply(manifest):
    p = subprocess.run(["kubectl", "--context", context, "-n", namespace, "apply", "-f", "-"],
                       input=manifest, text=True, capture_output=True)
    assert p.returncode == 0, f"apply failed:\n{manifest}\n{p.stderr}"


server = json.loads(kubectl("config", "view", "--minify", "--raw", "-o", "json"))["clusters"][0]["cluster"]["server"]
assert server.startswith(("https://127.0.0.1:", "https://localhost:")), "refusing a nonlocal cluster"

def crd_names():
    """Every CustomResourceDefinition in the cluster right now."""
    raw = run(["kubectl", "--context", context, "get", "crd", "-o", "name"]).stdout
    return {line.strip() for line in raw.splitlines() if line.strip()}

before_crds = crd_names()

try:
    run([helm_bin, "uninstall", "eg", "-n", controller_ns, "--kube-context", context])
    run(["kubectl", "--context", context, "delete", "namespace", controller_ns, "--ignore-not-found", "--wait=false"])
    # Helm cannot install into a namespace that is still terminating, and
    # this one carries a certgen Job and webhooks that take a while to go.
    deadline = time.time() + 240
    while time.time() < deadline:
        if run(["kubectl", "--context", context, "get", "namespace", controller_ns]).returncode != 0:
            break
        time.sleep(5)
    else:
        raise AssertionError(f"namespace {controller_ns} was still terminating after 4 minutes")
    ok([helm_bin, "install", "eg", controller_chart, "--version", controller_version,
        "-n", controller_ns, "--create-namespace", "--kube-context", context, "--wait", "--timeout", "8m"])
    kubectl("wait", "--for=condition=Established", "crd/gateways.gateway.networking.k8s.io",
            "crd/httproutes.gateway.networking.k8s.io", "--timeout=120s")

    run(["kubectl", "--context", context, "delete", "namespace", namespace, "--ignore-not-found", "--wait=true", "--timeout=120s"])
    kubectl("create", "namespace", namespace)

    ok(["kubectl", "--context", context, "apply", "-f", "-"], input=f"""apiVersion: gateway.networking.k8s.io/v1
kind: GatewayClass
metadata:
  name: {gateway_class}
spec:
  controllerName: gateway.envoyproxy.io/gatewayclass-controller
""")
    apply(f"""apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: edge
spec:
  gatewayClassName: {gateway_class}
  listeners:
    - name: http
      port: 80
      protocol: HTTP
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: shop
spec:
  parentRefs:
    - name: edge
  rules:
    - backendRefs:
        - name: does-not-exist
          port: 80
""")

    def scan():
        p = run(["./bin/k8g", "scan", "--context", context, "-n", namespace, "--llm", "off",
                 "--include-gateway-api", "-o", "json"])
        assert p.returncode in (0, 1, 3), f"scan exited {p.returncode}: {p.stderr[:400]}"
        report = json.loads(p.stdout)
        return {f["analyzer"] + "/" + f["resource"]["name"] for f in report.get("findings", [])}

    # The controller writes the conditions asynchronously.
    def conditions(kind, name):
        status = json.loads(kubectl("-n", namespace, "get", kind, name, "-o", "json")).get("status", {})
        if kind == "httproute":
            return {c["type"]: c["status"] for p in status.get("parents", []) for c in p.get("conditions", [])}
        return {c["type"]: c["status"] for c in status.get("conditions", [])}

    gateway, route = {}, {}
    deadline = time.time() + 180
    while time.time() < deadline:
        gateway, route = conditions("gateway", "edge"), conditions("httproute", "shop")
        if gateway.get("Programmed") == "False" and route.get("ResolvedRefs") == "False":
            break
        time.sleep(5)
    assert gateway.get("Programmed") == "False", (
        f"the controller did not record the Gateway as not Programmed, so the case does not reproduce: {gateway}")
    assert route.get("ResolvedRefs") == "False", (
        f"the controller did not record the route's backend as unresolved: {route}")

    found = scan()
    assert "gateway.not-programmed/edge" in found, (
        f"K8G must report the Gateway the controller could not program; findings: {sorted(found)}")
    assert "httproute.unresolved-refs/shop" in found, (
        f"K8G must report the unresolved backend the controller recorded; findings: {sorted(found)}")
    # Accepted is True on both, so neither "not accepted" rule may fire.
    assert not any(f.startswith(("gateway.not-accepted", "httproute.not-accepted")) for f in found), (
        f"the controller accepted both objects, so no not-accepted finding may appear: {sorted(found)}")

    # Without the flag, the Gateway API objects are not collected at all.
    off = run(["./bin/k8g", "scan", "--context", context, "-n", namespace, "--llm", "off", "-o", "json"])
    assert off.returncode in (0, 1, 3), off.stderr[:300]
    offset = {f["analyzer"] for f in json.loads(off.stdout).get("findings", [])}
    assert not any(a.startswith(("gateway.", "httproute.")) for a in offset), (
        f"--include-gateway-api is opt-in; without it nothing Gateway API may be reported: {sorted(offset)}")

    print(f"PASS: Gateway API on kind-k8g-lab behind a real Envoy Gateway {controller_version} -- K8G "
          f"collected the objects only with --include-gateway-api, reported the Gateway the controller "
          f"accepted but could not program and the HTTPRoute's unresolved backend reference, and raised "
          f"no not-accepted finding for objects the controller did accept.")
finally:
    run(["kubectl", "--context", context, "delete", "namespace", namespace, "--ignore-not-found", "--wait=false"])
    run(["kubectl", "--context", context, "delete", "gatewayclass", gateway_class, "--ignore-not-found"])
    run([helm_bin, "uninstall", "eg", "-n", controller_ns, "--kube-context", context])
    run(["kubectl", "--context", context, "delete", "namespace", controller_ns, "--ignore-not-found", "--wait=false"])
    # Helm never removes CustomResourceDefinitions it installed, so the
    # lab would keep them. Only the ones this run added are deleted, never
    # one that was already there.
    added = sorted(crd_names() - before_crds)
    if added:
        run(["kubectl", "--context", context, "delete", *added, "--ignore-not-found", "--wait=false"])
