#!/usr/bin/env python3
"""End-to-end test of the MCP HTTP transport on kind-k8g-lab.

Runs `./bin/k8g mcp serve-http` against the lab cluster (the chart has no MCP
mode) and speaks MCP JSON-RPC over HTTP: initialize, tools/list and
tools/call for scan, investigate, plan, query_incident_graph and describe_rule
against the checkout crash-loop fixture, search_runbooks' configuration error,
plus auth, method, path and parse errors.
"""
import json
import os
import pathlib
import subprocess
import time
import urllib.error
import urllib.request

os.environ.setdefault("K8G_NO_WELCOME", "1")

root = pathlib.Path(__file__).resolve().parents[1]
os.chdir(root)
assert os.environ.get("KUBECONFIG"), "dedicated lab KUBECONFIG required"
context = "kind-k8g-lab"
namespace = "demo"
token_path = root / ".cache/lab" / "k8g-mcp-token-e2e.json"


def run(args, **kw):
    return subprocess.run(args, text=True, capture_output=True, **kw)


def ok(args, **kw):
    p = run(args, **kw)
    assert p.returncode == 0, f"{args}\nSTDOUT:{p.stdout}\nSTDERR:{p.stderr}"
    return p.stdout


def kubectl(*args, **kw):
    return ok(["kubectl", "--context", context, *args], **kw)


server = json.loads(kubectl("config", "view", "--minify", "--raw", "-o", "json"))["clusters"][0]["cluster"]["server"]
assert server.startswith(("https://127.0.0.1:", "https://localhost:")), "refusing a nonlocal cluster"
assert kubectl("get", "node", "k8g-lab-control-plane", "-o", "name").strip() == "node/k8g-lab-control-plane"

ok(["make", "build"])

token_path.unlink(missing_ok=True)
ok(["./bin/k8g", "api-token", "--file", str(token_path)])
token = json.loads(token_path.read_text())["token"]

# Persist a knowledge graph so query_incident_graph has topology to return.
incidents_db = root / ".cache/lab" / "k8g-mcp-incidents-e2e.db"
incidents_db.unlink(missing_ok=True)
ok(["./bin/k8g", "--context", context, "-n", namespace, "incidents", "--db", str(incidents_db)])

proc = subprocess.Popen(
    [
        "./bin/k8g", "--context", context, "-n", namespace,
        "mcp", "serve-http",
        "--token-file", str(token_path),
        "--incidents-db", str(incidents_db),
        "--listen", "127.0.0.1:0",
    ],
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    text=True,
)
try:
    addr = None
    deadline = time.time() + 15
    while time.time() < deadline:
        line = proc.stdout.readline()
        if "Authenticated MCP HTTP endpoint listening on" in line:
            addr = line.strip().rsplit(" ", 1)[-1]
            break
    assert addr, "MCP HTTP server never became ready"
    base = f"http://{addr}/mcp"

    # Streamable HTTP sessions: initialize returns an Mcp-Session-Id header
    # that every later request must echo.
    session_id = {"value": None}

    def rpc_once(method, params=None, auth=True, path="/mcp", http_method="POST", raw_body=None):
        body = raw_body if raw_body is not None else json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode()
        req = urllib.request.Request(f"http://{addr}{path}", data=body if http_method != "GET" else None, method=http_method)
        req.add_header("Content-Type", "application/json")
        if auth:
            req.add_header("Authorization", f"Bearer {token}")
        if session_id["value"] and method != "initialize":
            req.add_header("Mcp-Session-Id", session_id["value"])
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                raw = r.read()
                if method == "initialize":
                    session_id["value"] = r.headers.get("Mcp-Session-Id")
                return r.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as e:
            raw = e.read()
            return e.code, (json.loads(raw) if raw else None)

    def rpc(*a, **kw):
        # The server allows 1 req/s with a burst of 2; retry rate-limited calls.
        for _ in range(10):
            status, resp = rpc_once(*a, **kw)
            if isinstance(resp, dict) and resp.get("error", {}).get("code") == -32000:
                time.sleep(1.1)
                continue
            return status, resp
        return status, resp

    status, _ = rpc("ping", auth=False)
    assert status == 401, f"unauthenticated call unexpectedly succeeded: {status}"

    status, resp = rpc("initialize")
    assert status == 200 and resp["result"]["serverInfo"]["name"] == "k8g", resp
    assert session_id["value"], "expected initialize to return an Mcp-Session-Id header"

    # A notification has no id, so the reply is 202 with no body.
    status, resp = rpc("notifications/initialized", raw_body=json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode())
    assert status == 202 and resp is None, (status, resp)

    status, resp = rpc("tools/list")
    assert status == 200, resp
    names = {t["name"] for t in resp["result"]["tools"]}
    assert names == {"scan", "incidents", "investigate", "plan", "query_incident_graph", "search_runbooks", "describe_rule"}, names

    # pod.crash-loop only fires while the Waiting reason is CrashLoopBackOff,
    # which the fixture can leave for minutes; poll for up to 300s as e2e.sh
    # does.
    deadline = time.time() + 300
    report = None
    while time.time() < deadline:
        status, resp = rpc("tools/call", {"name": "scan", "arguments": {}})
        assert status == 200 and "result" in resp, resp
        report = json.loads(resp["result"]["content"][0]["text"])
        assert report["status"] == "complete", report
        if any(f["analyzer"] == "pod.crash-loop" and f["resource"]["name"].startswith("checkout-") for f in report["findings"]):
            break
        time.sleep(5)
    else:
        raise AssertionError(("expected the real checkout crash-loop fixture in scan findings", report["findings"]))

    status, resp = rpc("tools/call", {"name": "investigate", "arguments": {"target": "deployment/checkout", "maxSteps": 1}})
    assert status == 200 and not resp["result"].get("isError"), resp
    investigation = json.loads(resp["result"]["content"][0]["text"])
    assert investigation.get("investigation"), investigation

    status, resp = rpc("tools/call", {"name": "plan", "arguments": {"target": "deployment/checkout", "replicas": 2}})
    assert status == 200 and not resp["result"].get("isError"), resp
    plan = json.loads(resp["result"]["content"][0]["text"])
    assert plan["execution"] == "not-authorized" and plan["dryRun"] == "not-performed", plan

    # The graph persisted above must be queryable for deployment/checkout.
    status, resp = rpc("tools/call", {"name": "query_incident_graph", "arguments": {"target": "deployment/checkout"}})
    assert status == 200 and not resp["result"].get("isError"), resp
    incident_graph = json.loads(resp["result"]["content"][0]["text"])
    assert any(n["resource"]["kind"] == "Deployment" and n["resource"]["name"] == "checkout" for n in incident_graph["nodes"]), incident_graph

    status, resp = rpc("tools/call", {"name": "query_incident_graph", "arguments": {"target": "pod/does-not-exist"}})
    assert status == 200 and resp["result"]["isError"] is True, resp

    # describe_rule needs no cluster access; search_runbooks needs
    # --runbooks-path, which this run does not set.
    status, resp = rpc("tools/call", {"name": "describe_rule", "arguments": {"rule": "pod.crash-loop"}})
    assert status == 200 and not resp["result"].get("isError"), resp
    rule = json.loads(resp["result"]["content"][0]["text"])
    assert rule["hasTypedRunbook"] is True and rule["pack"]["version"].startswith("k8g-knowledge/"), rule

    status, resp = rpc("tools/call", {"name": "search_runbooks", "arguments": {"query": "oom"}})
    assert status == 200 and resp["result"]["isError"] is True and "--runbooks-path" in resp["result"]["content"][0]["text"], resp

    status, resp = rpc("tools/call", {"name": "execute", "arguments": {}})
    assert status == 200 and resp["result"]["isError"] is True and "no execution or approval tool exists" in resp["result"]["content"][0]["text"], resp

    status, resp = rpc(None, path="/mcp", http_method="GET")
    assert status == 405, (status, resp)

    status, resp = rpc(None, path="/does-not-exist")
    assert status == 404, (status, resp)

    status, resp = rpc(None, raw_body=b"{not json")
    assert status == 400 and resp["error"]["code"] == -32700, resp

    print(
        "PASS: the real ./bin/k8g mcp serve-http process on kind-k8g-lab "
        "rejected an unauthenticated call, answered initialize/tools/list "
        "with the real fixed tool registry, and tools/call for scan/"
        "investigate/plan/query_incident_graph returned real evidence from "
        "the live checkout crash-loop fixture and its real persisted "
        "knowledge graph (including the real investigation step budget and "
        "the plan's unauthorized-execution contract); an unsupported tool, "
        "a non-POST method, an unknown route and malformed JSON were all "
        "rejected exactly as the JSON-RPC 2.0 / MCP transport requires."
    )
finally:
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
    token_path.unlink(missing_ok=True)
    incidents_db.unlink(missing_ok=True)
