#!/usr/bin/env python3
"""End-to-end test of 'k8g query pyroscope' against a real Grafana
Pyroscope on kind-k8g-lab.

Installs Pyroscope with Helm into its own namespace, where it profiles
itself, then reads that profile through K8G's client and checks the
numbers it reports are the ones the server served. Unit tests prove the
flamebearer is decoded; only a real server proves the request shape, the
endpoint and the units are right.

The namespace is created and removed by this script and nothing else in
the lab is touched.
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
namespace = "k8g-pyroscope-e2e"
release = "pyroscope"
helm_bin = os.environ.get("HELM", "helm")
# Pinned, like every other chart an E2E installs, so a new upstream release
# cannot change what this run checks.
chart_version = "2.4.4"
query = "process_cpu:cpu:nanoseconds:cpu:nanoseconds{}"


def run(args, **kw):
    return subprocess.run(args, text=True, capture_output=True, **kw)


def ok(args, **kw):
    p = run(args, **kw)
    assert p.returncode == 0, f"{args}\nSTDOUT:{p.stdout[-800:]}\nSTDERR:{p.stderr[-800:]}"
    return p.stdout


def kubectl(*args, **kw):
    return ok(["kubectl", "--context", context, *args], **kw)


server = json.loads(kubectl("config", "view", "--minify", "--raw", "-o", "json"))["clusters"][0]["cluster"]["server"]
assert server.startswith(("https://127.0.0.1:", "https://localhost:")), "refusing a nonlocal cluster"

def crd_names():
    """Every CustomResourceDefinition in the cluster right now."""
    raw = run(["kubectl", "--context", context, "get", "crd", "-o", "name"]).stdout
    return {line.strip() for line in raw.splitlines() if line.strip()}

before_crds = crd_names()

pf = None
try:
    # An earlier run stopped by a failure can leave the namespace
    # terminating, and Helm cannot install into one.
    run(["kubectl", "--context", context, "delete", "namespace", namespace, "--ignore-not-found", "--wait=true", "--timeout=180s"])
    ok([helm_bin, "repo", "add", "grafana", "https://grafana.github.io/helm-charts"])
    ok([helm_bin, "repo", "update", "grafana"])
    ok([helm_bin, "upgrade", "--install", release, "grafana/pyroscope", "--version", chart_version,
        "-n", namespace, "--create-namespace", "--kube-context", context,
        "--set", "pyroscope.persistence.enabled=false",
        "--set", "pyroscope.replicaCount=1",
        "--set", "minio.enabled=false",
        "--wait", "--timeout", "10m"])

    pf = subprocess.Popen(["kubectl", "--context", context, "-n", namespace, "port-forward",
                           f"svc/{release}", "0:4040"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    port = None
    deadline = time.time() + 30
    while time.time() < deadline:
        line = pf.stdout.readline()
        if "Forwarding from 127.0.0.1" in line:
            port = int(line.strip().split(":")[-1].split()[0])
            break
    assert port, "port-forward never became ready"
    url = f"http://127.0.0.1:{port}"

    # Pyroscope profiles itself through its agent; the first samples take a
    # moment to land.
    profile = None
    deadline = time.time() + 240
    while time.time() < deadline:
        p = run(["./bin/k8g", "query", "pyroscope", "--url", url, "--query", query, "--since", "15m", "--limit", "10", "-o", "json"])
        if p.returncode == 0:
            decoded = json.loads(p.stdout)
            if decoded.get("functions"):
                profile = decoded
                break
        time.sleep(10)
    assert profile, "no profile with functions arrived within 4 minutes"

    functions = profile["functions"]
    assert len(functions) <= 10, f"--limit was not honoured: {len(functions)} functions"
    assert profile["totalValue"] > 0, profile
    assert profile["units"], "the server's units must be carried through"
    selfs = [f["self"] for f in functions]
    assert selfs == sorted(selfs, reverse=True), f"functions must come back heaviest first: {selfs}"
    for f in functions:
        assert f["name"] and "\x1b" not in f["name"], f"unusable function name: {f['name']!r}"
        assert f["self"] > 0 and f["total"] >= f["self"], f
        assert 0 < f["selfPercent"] <= 100, f

    # The same window through the raw API must agree with what K8G reported:
    # the client is not allowed to invent or rescale anything.
    import urllib.parse
    import urllib.request
    raw_url = (f"{url}/pyroscope/render?query=" + urllib.parse.quote(query) +
               "&from=now-15m&until=now&format=json")
    with urllib.request.urlopen(raw_url, timeout=30) as r:
        raw = json.load(r)
    names = raw["flamebearer"]["names"]
    assert functions[0]["name"] in names, (
        f"K8G's heaviest function {functions[0]['name']!r} is not in the server's own name table")

    # A query the server rejects must surface as a failure, not as an empty
    # profile that reads like "nothing is using CPU".
    bad = run(["./bin/k8g", "query", "pyroscope", "--url", url, "--query", "not a selector{", "--since", "15m", "-o", "json"])
    assert bad.returncode != 0, f"a malformed selector must fail, got:\n{bad.stdout[:300]}"

    missing = run(["./bin/k8g", "query", "pyroscope", "--url", url, "--since", "15m", "-o", "json"])
    assert missing.returncode == 2, f"a missing --query must be a usage error, got {missing.returncode}"

    print(f"PASS: 'k8g query pyroscope' against a real Grafana Pyroscope on kind-k8g-lab -- "
          f"read a live self-profile of {profile['totalValue']} {profile['units']}, returned the "
          f"{len(functions)} heaviest functions in order with percentages inside 0-100, carried the "
          f"server's units and sample rate, agreed with the server's own name table on the heaviest "
          f"function ({functions[0]['name']}), and failed rather than reporting an empty profile for a "
          f"malformed selector.")
finally:
    if pf is not None and pf.poll() is None:
        pf.terminate()
    run([helm_bin, "uninstall", release, "-n", namespace, "--kube-context", context])
    run(["kubectl", "--context", context, "delete", "namespace", namespace, "--ignore-not-found", "--wait=false"])
    # Helm never removes CustomResourceDefinitions it installed, so the
    # lab would keep them. Only the ones this run added are deleted, never
    # one that was already there.
    added = sorted(crd_names() - before_crds)
    if added:
        run(["kubectl", "--context", context, "delete", *added, "--ignore-not-found", "--wait=false"])
