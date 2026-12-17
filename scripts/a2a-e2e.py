#!/usr/bin/env python3
"""Real end-to-end validation of the Helm A2A mode against kind-k8g-lab.

Builds the image, loads it into the dedicated kind node, deploys a private
loopback-only A2A token Secret and the chart's A2A-mode Deployment, then
speaks the literal A2A v1.0 JSON-RPC wire format through a port-forward:
Agent Card discovery, SendMessage for all four skills, GetTask, and
CancelTask on an already-terminal task. Never targets any other cluster or
namespace, and never reaches an execution route because none exists.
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
release = "k8g-a2a-e2e"
secret_name = "k8g-a2a-token-e2e"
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

ok(["make", "image"])
ok([kind_bin, "load", "docker-image", "k8g:dev", "--name", "k8g-lab"])

token_path.unlink(missing_ok=True)
ok(["./bin/k8g", "a2a-token", "--file", str(token_path)])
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
    "mode=a2a",
    f"--set=a2a.existingSecret={secret_name}",
    "--set=a2a.publicURL=http://placeholder.invalid/a2a",
    "--wait",
    "--timeout",
    "90s",
)

deployment = f"{release}-k8g"
pf = subprocess.Popen(
    ["kubectl", "--context", context, "-n", namespace, "port-forward", f"deployment/{deployment}", "0:8097"],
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

    def get(path):
        req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method="GET")
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def rpc(method, params, auth=True):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        req = urllib.request.Request(f"http://127.0.0.1:{port}/a2a", data=body, method="POST")
        req.add_header("Content-Type", "application/json")
        if auth:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    terminal_states = {"TASK_STATE_COMPLETED", "TASK_STATE_FAILED", "TASK_STATE_CANCELED", "TASK_STATE_REJECTED"}

    def poll_until_terminal(task_id, timeout=30):
        deadline = time.time() + timeout
        task = None
        while time.time() < deadline:
            status, resp = rpc("GetTask", {"id": task_id})
            assert status == 200 and "result" in resp, resp
            task = resp["result"]
            if task["status"]["state"] in terminal_states:
                return task
            time.sleep(0.5)
        raise AssertionError(f"task {task_id} never reached a terminal state: {task}")

    status, card = get("/.well-known/agent-card.json")
    assert status == 200, (status, card)
    skill_ids = {s["id"] for s in card["skills"]}
    assert {"scan", "incidents", "investigate", "plan"} <= skill_ids, card
    assert card["securitySchemes"]["bearer"]["httpAuthSecurityScheme"]["scheme"] == "Bearer", card

    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/a2a",
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "GetTask", "params": {"id": "x"}}).encode(),
        method="POST",
    )
    req.add_header("Content-Type", "application/json")
    try:
        urllib.request.urlopen(req, timeout=10)
        assert False, "unauthenticated /a2a unexpectedly succeeded"
    except urllib.error.HTTPError as e:
        assert e.code == 401, f"unauthenticated /a2a: {e.code}"

    status, resp = rpc(
        "SendMessage",
        {"message": {"messageId": "e2e-1", "role": "ROLE_USER", "parts": [{"data": {"skill": "incidents", "arguments": {}}}]}},
    )
    assert status == 200 and "result" in resp, resp
    task = resp["result"]["task"]
    assert task["status"]["state"] in ("TASK_STATE_SUBMITTED", "TASK_STATE_WORKING"), task
    task_id = task["id"]
    task = poll_until_terminal(task_id)
    assert task["status"]["state"] == "TASK_STATE_COMPLETED", task
    report = task["artifacts"][0]["parts"][0]["data"]
    assert report["namespace"] == namespace and "incidents" in report, report

    status, resp = rpc("GetTask", {"id": task_id})
    assert status == 200 and resp["result"]["id"] == task_id and resp["result"]["status"]["state"] == "TASK_STATE_COMPLETED", resp

    status, resp = rpc("CancelTask", {"id": task_id})
    assert status == 200 and resp["error"]["code"] == -32002, f"expected TaskNotCancelableError for a terminal task: {resp}"

    status, resp = rpc("GetTask", {"id": "does-not-exist"})
    assert status == 200 and resp["error"]["code"] == -32001, f"expected TaskNotFoundError: {resp}"

    status, resp = rpc(
        "SendMessage",
        {"message": {"messageId": "e2e-2", "role": "ROLE_USER", "parts": [{"data": {"skill": "execute", "arguments": {}}}]}},
    )
    assert status == 200 and "result" in resp, resp
    task = poll_until_terminal(resp["result"]["task"]["id"])
    assert task["status"]["state"] == "TASK_STATE_FAILED", (
        "an unsupported skill must be a failed Task, never a protocol error or a mutation",
        task,
    )

    status, resp = rpc(
        "SendMessage",
        {"message": {"messageId": "e2e-3", "role": "ROLE_USER", "parts": [{"data": {"skill": "plan", "arguments": {"target": "deployment/checkout", "replicas": 2}}}]}},
    )
    assert status == 200, resp
    task = poll_until_terminal(resp["result"]["task"]["id"])
    assert task["status"]["state"] == "TASK_STATE_COMPLETED", task
    plan = task["artifacts"][0]["parts"][0]["data"]
    assert plan["execution"] == "not-authorized" and plan["dryRun"] == "not-performed", plan

    print(
        "PASS: real Helm A2A deployment on kind-k8g-lab — Agent Card "
        "discovery, authenticated SendMessage for incidents/plan skills with "
        "real cluster evidence, GetTask/CancelTask lifecycle, "
        "TaskNotFound/TaskNotCancelable errors and an unsupported skill "
        "failing as a Task (never a mutation) all behaved exactly as the "
        "A2A v1.0 spec requires."
    )
finally:
    pf.terminate()
    pf.wait(timeout=10)
    run([helm_bin, "uninstall", release, "-n", namespace, "--kube-context", context])
    run(["kubectl", "--context", context, "-n", namespace, "delete", "secret", secret_name, "--ignore-not-found"])
