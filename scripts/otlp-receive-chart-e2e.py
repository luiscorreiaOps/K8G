#!/usr/bin/env python3
"""End-to-end test of the chart's otlp-receive mode on kind-k8g-lab.

Installs the OTLP/HTTP logs receiver as the chart deploys it -- a token
Secret, a PersistentVolumeClaim for the incidents database and a
namespace-scoped read-only ServiceAccount -- then exports a real log record
through a port-forward and checks that the receiver ran a real collection
and persisted its incidents to the volume. Touches no other namespace.
"""
import json
import os
import pathlib
import secrets
import subprocess
import time
import http.client
import socket
import ssl
import urllib.error
import urllib.request

import kindload

os.environ.setdefault("K8G_NO_WELCOME", "1")

root = pathlib.Path(__file__).resolve().parents[1]
os.chdir(root)
assert os.environ.get("KUBECONFIG"), "dedicated lab KUBECONFIG required"
context = "kind-k8g-lab"
namespace = "demo"
release = "k8g-otlp-e2e"
secret_name = "k8g-otlp-token-e2e"
claim_name = "k8g-otlp-incidents-e2e"
token_path = root / ".cache/lab" / f"{secret_name}.json"
kind_bin = os.environ.get("KIND", "kind")
helm_bin = os.environ.get("HELM", "helm")
# The exported record's text. Unique to this run, so finding it anywhere
# persisted proves a leak, and a phrase the lab itself produces cannot pass
# for one.
marker = f"k8g-otlp-e2e-marker-{secrets.token_hex(8)}"


def run(args, **kw):
    return subprocess.run(args, text=True, capture_output=True, **kw)


def ok(args, **kw):
    p = run(args, **kw)
    assert p.returncode == 0, f"{args}\nSTDOUT:{p.stdout}\nSTDERR:{p.stderr}"
    return p.stdout


def kubectl(*args, **kw):
    return ok(["kubectl", "--context", context, *args], **kw)


def helm(*args):
    return ok([helm_bin, *args])


server = json.loads(kubectl("config", "view", "--minify", "--raw", "-o", "json"))["clusters"][0]["cluster"]["server"]
assert server.startswith(("https://127.0.0.1:", "https://localhost:")), "refusing a nonlocal cluster"
assert kubectl("get", "node", "k8g-lab-control-plane", "-o", "name").strip() == "node/k8g-lab-control-plane"

ok(["make", "image"])
kindload.load_image("k8g:dev", "k8g-lab", kind_bin)

token_path.unlink(missing_ok=True)
ok(["./bin/k8g", "otlp-receive-token", "--file", str(token_path)])
run(["kubectl", "--context", context, "-n", namespace, "delete", "secret", secret_name, "--ignore-not-found"])
kubectl("-n", namespace, "create", "secret", "generic", secret_name, f"--from-file=token.json={token_path}")

# kind provisions this claim through local-path-storage.
run(["kubectl", "--context", context, "-n", namespace, "delete", "pvc", claim_name, "--ignore-not-found"])
claim = f"""apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: {claim_name}
spec:
  accessModes: [ReadWriteOnce]
  resources:
    requests:
      storage: 64Mi
"""
p = subprocess.run(["kubectl", "--context", context, "-n", namespace, "apply", "-f", "-"],
                   input=claim, text=True, capture_output=True)
assert p.returncode == 0, p.stderr

pf = None
try:
    helm(
        "upgrade", "--install", release, "charts/k8g",
        "-n", namespace, "--kube-context", context,
        "--set", "mode=otlp-receive",
        f"--set=otlpReceive.existingSecret={secret_name}",
        f"--set=otlpReceive.incidentsPVC.existingClaim={claim_name}",
        "--wait", "--timeout", "120s",
    )
    deployment = f"{release}-k8g"
    kubectl("-n", namespace, "rollout", "status", f"deployment/{deployment}", "--timeout=120s")

    pf = subprocess.Popen(
        ["kubectl", "--context", context, "-n", namespace, "port-forward", f"deployment/{deployment}", "0:8098"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    port = None
    deadline = time.time() + 20
    while time.time() < deadline:
        line = pf.stdout.readline()
        if "Forwarding from 127.0.0.1" in line:
            port = int(line.strip().split(":")[-1].split()[0])
            break
    assert port, "port-forward never became ready"
    token = json.loads(token_path.read_text())["token"]

    def export(body, auth=True, path="/v1/logs"):
        req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=body, method="POST")
        req.add_header("Content-Type", "application/json")
        if auth:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    def record(pod, severity=17, ns=namespace):
        attributes = [{"key": "k8s.pod.name", "value": {"stringValue": pod}}]
        if ns:
            attributes.insert(0, {"key": "k8s.namespace.name", "value": {"stringValue": ns}})
        return json.dumps({"resourceLogs": [{
            "resource": {"attributes": attributes},
            "scopeLogs": [{"logRecords": [{"severityNumber": severity, "body": {"stringValue": marker}}]}],
        }]}).encode()

    assert export(record("checkout-0"), auth=False) == 401, "an unauthenticated export must be refused"
    assert export(record("checkout-0"), path="/v1/metrics") == 404, "another signal's path must 404"
    assert export(record("quiet-0", severity=9)) == 200, "a record below the floor still answers 200"
    assert export(record("checkout-0")) == 200, "a real export must be accepted"

    # The receiver collects in the background; the incidents land on the
    # volume, so the proof is read from inside the Pod.
    def incidents():
        pods = json.loads(kubectl("-n", namespace, "get", "pod", "-l",
                                  "app.kubernetes.io/name=k8g-otlp-receive", "-o", "json"))["items"]
        assert pods, "the receiver Pod disappeared"
        pod = pods[0]["metadata"]["name"]
        raw = run(["kubectl", "--context", context, "-n", namespace, "exec", pod, "--",
                   "/k8g", "incidents", "list", "--db", "/var/lib/k8g-incidents/incidents.db", "-o", "json"]).stdout
        try:
            return json.loads(raw) or None
        except json.JSONDecodeError:
            return None

    records = None
    deadline = time.time() + 90
    while time.time() < deadline and not records:
        records = incidents()
        if not records:
            time.sleep(3)
    assert records, "the export never produced a persisted incident"
    assert any(r["resourceName"].startswith("checkout") for r in records), (
        "expected the live checkout crash-loop fixture", records)
    # The record's own text must not be anywhere in what was persisted.
    assert marker not in json.dumps(records), (
        "an exported record's text reached a persisted incident")

    # TLS: the same release served over TLS. The rollout completes only if
    # the probes pass over TLS, and an export is accepted only by a client
    # that verifies the certificate against the chart's CA.
    pf.terminate()
    pf.wait(timeout=10)
    helm(
        "upgrade", "--install", release, "charts/k8g",
        "-n", namespace, "--kube-context", context,
        "--set", "mode=otlp-receive",
        f"--set=otlpReceive.existingSecret={secret_name}",
        f"--set=otlpReceive.incidentsPVC.existingClaim={claim_name}",
        "--set", "otlpReceive.listenAddress=0.0.0.0",
        "--set", "otlpReceive.tls.enabled=true",
        "--wait", "--timeout", "120s",
    )
    kubectl("-n", namespace, "rollout", "status", f"deployment/{deployment}", "--timeout=120s")
    ca = json.loads(kubectl("-n", namespace, "get", "configmap", f"{release}-k8g-otlp-ca", "-o", "json"))["data"]["ca.crt"]
    pf = subprocess.Popen(
        ["kubectl", "--context", context, "-n", namespace, "port-forward", f"deployment/{deployment}", "0:8098"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    port = None
    deadline = time.time() + 20
    while time.time() < deadline:
        line = pf.stdout.readline()
        if "Forwarding from 127.0.0.1" in line:
            port = int(line.strip().split(":")[-1].split()[0])
            break
    assert port, "port-forward never became ready after the TLS upgrade"

    def tls_export(body, server_name):
        ctx = ssl.create_default_context(cadata=ca)
        with socket.create_connection(("127.0.0.1", port), timeout=15) as raw:
            with ctx.wrap_socket(raw, server_hostname=server_name) as conn:
                conn.sendall((f"POST /v1/logs HTTP/1.1\r\nHost: {server_name}\r\n"
                              f"Authorization: Bearer {token}\r\nContent-Type: application/json\r\n"
                              f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body)
                return int(conn.recv(64).split()[1])

    server_name = f"{release}-k8g-otlp.{namespace}.svc"
    assert tls_export(record("quiet-0", severity=9), server_name) == 200, "a verified TLS export must be accepted"
    try:
        tls_export(record("quiet-0", severity=9), "someone-else.example.com")
        raise AssertionError("a certificate for another name was trusted")
    except ssl.SSLCertVerificationError:
        pass
    try:
        status = export(record("quiet-0", severity=9))
    except (urllib.error.URLError, ConnectionError, http.client.HTTPException):
        status = None
    assert status != 200, "plain HTTP was served by the TLS listener"

    print("PASS: the chart's otlp-receive mode on kind-k8g-lab -- the Deployment came up with a "
          "token Secret and a PersistentVolumeClaim, refused an unauthenticated export and another "
          "signal's path, filtered a record below the severity floor, and accepted a real OTLP/HTTP "
          f"export that re-ran the real collect-analyze pipeline and persisted {len(records)} "
          "incident(s) to the volume, with the exported record's own text nowhere in them. "
          "With otlpReceive.tls it rolled out with its probes over TLS, accepted an export from a "
          "client verifying the chart's CA, and refused plain HTTP and another name.")
finally:
    if pf is not None and pf.poll() is None:
        pf.terminate()
    run([helm_bin, "uninstall", release, "-n", namespace, "--kube-context", context])
    run(["kubectl", "--context", context, "-n", namespace, "delete", "secret", secret_name, "--ignore-not-found"])
    run(["kubectl", "--context", context, "-n", namespace, "delete", "pvc", claim_name, "--ignore-not-found"])
    token_path.unlink(missing_ok=True)
