#!/usr/bin/env python3
"""Real end-to-end validation of `k8g guardian --falco-log/--tetragon-log`
and `k8g guardian watch-runtime` against REAL Falco and Tetragon eBPF
sensors deployed into kind-k8g-lab -- not a documented-infeasibility
fallback: this environment's kernel supports eBPF (BTF present, modern
eBPF driver), and both sensors load real probes against the shared host
kernel.

Deploys Falco (falcosecurity/falco, driver.kind=modern_ebpf) and Tetragon
(cilium/tetragon) via Helm, execs a real `cat /etc/shadow` inside a real
Pod to trigger one real sensitive-file-read action, retrieves each
sensor's own JSON event log, and asserts: a real Falco signal, a real
Tetragon signal, and -- since both fire for the very same resource within
milliseconds of each other -- a real correlated-runtime-signal tying them
together, from both the one-shot `guardian` command and the continuous
`watch-runtime` command.
"""
import json
import os
import pathlib
import subprocess
import tempfile
import time

root = pathlib.Path(__file__).resolve().parents[1]
os.chdir(root)
assert os.environ.get("KUBECONFIG"), "dedicated lab KUBECONFIG required"
context = "kind-k8g-lab"
namespace = "demo"
falco_release = "k8g-falco-e2e"
tetragon_release = "k8g-tetragon-e2e"
pod_name = "gk-violator"
kind_bin = os.environ.get("KIND", "kind")
helm_bin = os.environ.get("HELM", "helm")
BIN = "./bin/k8g"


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


def wait_for(predicate, timeout=180, interval=3):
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

ns_yaml = ok(["kubectl", "create", "namespace", namespace, "--dry-run=client", "-o", "yaml"])
kubectl("apply", "-f", "-", input=ns_yaml)

run([helm_bin, "repo", "add", "falcosecurity", "https://falcosecurity.github.io/charts"])
run([helm_bin, "repo", "add", "cilium", "https://helm.cilium.io"])
ok([helm_bin, "repo", "update", "falcosecurity", "cilium"])

try:
    helm(
        "upgrade", "--install", falco_release, "falcosecurity/falco", "-n", namespace,
        "--kube-context", context,
        "--set", "driver.kind=modern_ebpf",
        "--set", "falco.json_output=true",
        "--set", "tty=true",
        "--wait", "--timeout", "180s",
    )
    helm(
        "upgrade", "--install", tetragon_release, "cilium/tetragon", "-n", namespace,
        "--kube-context", context,
        "--set", "tetragon.exportFilename=tetragon.log",
        "--wait", "--timeout", "180s",
    )

    def falco_pod():
        raw = kubectl("-n", namespace, "get", "pods", "-l", f"app.kubernetes.io/instance={falco_release}", "-o", "json")
        items = [i for i in json.loads(raw)["items"] if i["status"].get("phase") == "Running"]
        return items[0]["metadata"]["name"] if items else None

    def tetragon_pod():
        raw = kubectl(
            "-n", namespace, "get", "pods",
            "-l", f"app.kubernetes.io/instance={tetragon_release},app.kubernetes.io/component=agent",
            "-o", "json",
        )
        items = [
            i for i in json.loads(raw)["items"]
            if i["status"].get("phase") == "Running" and "-operator-" not in i["metadata"]["name"]
        ]
        return items[0]["metadata"]["name"] if items else None

    fpod = wait_for(falco_pod)
    tpod = wait_for(tetragon_pod)
    kubectl("-n", namespace, "wait", "--for=condition=ready", f"pod/{fpod}", "--timeout=120s")
    kubectl("-n", namespace, "wait", "--for=condition=ready", f"pod/{tpod}", "--timeout=120s")

    # The real target Pod the triggered action runs inside.
    run(["kubectl", "--context", context, "-n", namespace, "delete", "pod", pod_name, "--ignore-not-found", "--wait=true"])
    kubectl("-n", namespace, "run", pod_name, "--image=alpine:3.20", "--restart=Never", "--", "sleep", "3600")
    kubectl("-n", namespace, "wait", "--for=condition=ready", f"pod/{pod_name}", "--timeout=60s")

    # The one real triggered action both sensors must independently observe.
    kubectl("-n", namespace, "exec", pod_name, "--", "cat", "/etc/shadow")
    time.sleep(8)  # let both sensors flush their own event buffers to their logs

    falco_raw = kubectl("-n", namespace, "logs", fpod)
    falco_lines = [l for l in falco_raw.splitlines() if l.strip().startswith("{")]
    assert falco_lines, f"no JSON lines in Falco logs:\n{falco_raw[-4000:]}"

    tetragon_containers = {c["name"] for c in json.loads(kubectl("-n", namespace, "get", "pod", tpod, "-o", "json"))["spec"]["containers"]}
    # The agent DaemonSet's "tetragon" container runs the real binary and
    # has /var/log/tetragon/tetragon.log; an optional "export-stdout"
    # sidecar (cilium/tetragon chart's container.export.stdout) only tails
    # that file to its own stdout and lacks a full userspace (no `cat`).
    tetragon_container = "tetragon" if "tetragon" in tetragon_containers else sorted(tetragon_containers)[0]
    tetragon_raw = kubectl("-n", namespace, "exec", tpod, "-c", tetragon_container, "--", "cat", "/var/log/tetragon/tetragon.log")
    tetragon_lines = [l for l in tetragon_raw.splitlines() if l.strip().startswith("{")]
    assert tetragon_lines, f"no JSON lines in Tetragon export:\n{tetragon_raw[-4000:]}"

    with tempfile.TemporaryDirectory(prefix="k8g-guardian-ebpf-e2e-") as d:
        falco_log = pathlib.Path(d) / "falco.jsonl"
        tetragon_log = pathlib.Path(d) / "tetragon.jsonl"
        falco_log.write_text("\n".join(falco_lines) + "\n")
        tetragon_log.write_text("\n".join(tetragon_lines) + "\n")

        p = run([
            BIN, "guardian",
            "--falco-log", str(falco_log),
            "--tetragon-log", str(tetragon_log),
            "--correlation-window", "30s",
            "-o", "json",
        ])
        assert p.returncode == 0, f"stdout={p.stdout!r} stderr={p.stderr!r}"
        signals = json.loads(p.stdout)["signals"]
        categories = {s["category"] for s in signals}
        assert any(c.startswith("falco:") for c in categories), categories
        assert "tetragon-sensitive-file-read" in categories, categories
        assert "correlated-runtime-signal" in categories, categories
        correlated = [s for s in signals if s["category"] == "correlated-runtime-signal"]
        assert any(s.get("resource", {}).get("name") == pod_name for s in correlated), correlated

        # The continuous path: one tick over the same already-written files
        # must produce the same real signals, including the correlation.
        p = run([
            BIN, "guardian", "watch-runtime",
            "--falco-log", str(falco_log),
            "--tetragon-log", str(tetragon_log),
            "--falco-checkpoint-file", str(pathlib.Path(d) / "falco.ckpt"),
            "--tetragon-checkpoint-file", str(pathlib.Path(d) / "tetragon.ckpt"),
            "--correlation-window", "30s",
            "--interval", "1s", "--samples", "1",
        ])
        assert p.returncode == 0, f"stdout={p.stdout!r} stderr={p.stderr!r}"
        watch_signals = [json.loads(l) for l in p.stdout.splitlines() if l.strip()]
        watch_categories = {s["category"] for s in watch_signals}
        assert "correlated-runtime-signal" in watch_categories, watch_categories

    print(
        "PASS: real Falco+Tetragon eBPF sensors deployed via Helm into kind-k8g-lab -- "
        "a real triggered /etc/shadow read inside a real Pod produced real Falco and "
        "Tetragon JSON events, and k8g guardian (one-shot and watch-runtime) correctly "
        "parsed both, detected signals from each, and correlated them into a single "
        "correlated-runtime-signal by resource identity and time."
    )
finally:
    run(["kubectl", "--context", context, "-n", namespace, "delete", "pod", pod_name, "--ignore-not-found"])
    run([helm_bin, "uninstall", tetragon_release, "-n", namespace, "--kube-context", context])
    run([helm_bin, "uninstall", falco_release, "-n", namespace, "--kube-context", context])
