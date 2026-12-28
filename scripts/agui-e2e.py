#!/usr/bin/env python3
"""End-to-end test of the AG-UI event stream on kind-k8g-lab, with a
demonstration client.

Runs the real ./bin/k8g agui-serve against the lab and connects to it the
way an AG-UI client does: a POST of RunAgentInput with
"Accept: text/event-stream", reading the "data:" lines as they arrive. It
checks the event sequence of a real run, that the findings it streams are
the lab's real ones, and that anything outside the closed request set ends
the run with RunError instead of being interpreted.

The client here is deliberately plain urllib, so the contract is exercised
rather than a library's idea of it.
"""
import json
import os
import pathlib
import subprocess
import sys
import time
import urllib.error
import urllib.request

os.environ.setdefault("K8G_NO_WELCOME", "1")

root = pathlib.Path(__file__).resolve().parents[1]
os.chdir(root)
assert os.environ.get("KUBECONFIG"), "dedicated lab KUBECONFIG required"
context = "kind-k8g-lab"
namespace = "demo"
token_path = root / ".cache/lab/agui-e2e.json"


def run(args, **kw):
    return subprocess.run(args, text=True, capture_output=True, **kw)


def ok(args, **kw):
    p = run(args, **kw)
    assert p.returncode == 0, f"{args}\nSTDOUT:{p.stdout}\nSTDERR:{p.stderr}"
    return p.stdout


server = json.loads(ok(["kubectl", "--context", context, "config", "view", "--minify", "--raw", "-o", "json"]))
endpoint = server["clusters"][0]["cluster"]["server"]
assert endpoint.startswith(("https://127.0.0.1:", "https://localhost:")), "refusing a nonlocal cluster"

token_path.unlink(missing_ok=True)
ok(["./bin/k8g", "agui-token", "--file", str(token_path)])
token = json.loads(token_path.read_text())["token"]

proc = subprocess.Popen(
    ["./bin/k8g", "--context", context, "-n", namespace, "agui-serve",
     "--token-file", str(token_path), "--listen", "127.0.0.1:0", "--llm", "off"],
    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
try:
    address = None
    deadline = time.time() + 20
    while time.time() < deadline:
        line = proc.stdout.readline()
        if "Authenticated AG-UI event stream listening on" in line:
            address = line.strip().rsplit(" ", 1)[-1].removesuffix("/agui")
            break
    assert address, "agui-serve never became ready"

    def events(content, token_value=token, accept="text/event-stream"):
        """One run, as an AG-UI client does it: POST, then read data lines."""
        body = json.dumps({
            "threadId": "t-e2e", "runId": "r-" + content.replace(" ", "-"),
            "messages": [{"id": "m1", "role": "user", "content": content}],
            "tools": [], "context": [], "forwardedProps": None,
        }).encode()
        req = urllib.request.Request(f"http://{address}/agui", data=body, method="POST")
        req.add_header("Content-Type", "application/json")
        req.add_header("Accept", accept)
        if token_value is not None:
            req.add_header("Authorization", f"Bearer {token_value}")
        out = []
        with urllib.request.urlopen(req, timeout=120) as response:
            assert response.headers.get("Content-Type") == "text/event-stream", response.headers.items()
            for raw in response:
                line = raw.decode("utf-8", "replace").strip()
                if line.startswith("data: "):
                    out.append(json.loads(line[len("data: "):]))
        return out

    scan = events("scan")
    kinds = [e["type"] for e in scan]
    assert kinds[0] == "RunStarted" and kinds[-1] == "RunFinished", kinds
    assert kinds.count("StepStarted") == 2 and kinds.count("StepFinished") == 2, kinds
    assert "TextMessageStart" in kinds and "TextMessageEnd" in kinds, kinds
    for e in scan:
        assert e.get("threadId") == "t-e2e" and e.get("runId") == "r-scan", e
    text = "\n".join(e["delta"] for e in scan if e["type"] == "TextMessageContent")
    assert "pod.crash-loop" in text, f"the stream must carry the lab's real findings:\n{text[:400]}"
    assert "checkout" in text, text[:400]

    grouped = events("incidents")
    grouped_text = "\n".join(e["delta"] for e in grouped if e["type"] == "TextMessageContent")
    assert "incident(s)" in grouped_text, grouped_text[:300]
    assert [e["type"] for e in grouped][-1] == "RunFinished"

    covered = events("coverage")
    coverage_text = "\n".join(e["delta"] for e in covered if e["type"] == "TextMessageContent")
    assert "Coverage of namespace" in coverage_text, coverage_text[:300]
    assert "pods" in coverage_text, f"the coverage answer must name what was collected:\n{coverage_text[:400]}"
    assert [e["type"] for e in covered][-1] == "RunFinished"

    changed = events("changes")
    changes_text = "\n".join(e["delta"] for e in changed if e["type"] == "TextMessageContent")
    assert "first failure signal at" in changes_text or "no timestamped failure signal" in changes_text.lower(), (
        f"the changes answer must either place changes against a failure signal or say there is none:\n{changes_text[:400]}")
    assert [e["type"] for e in changed][-1] == "RunFinished"

    refused = events("please fix the cluster")
    assert [e["type"] for e in refused] == ["RunStarted", "RunError"], [e["type"] for e in refused]
    assert refused[1].get("message"), refused[1]

    # Authentication and routing, before any stream exists.
    for name, kwargs, want in (
        ("no token", {"token_value": None}, 401),
        ("a wrong token", {"token_value": "0" * 64}, 401),
    ):
        try:
            events("scan", **kwargs)
            raise AssertionError(f"{name} must be refused")
        except urllib.error.HTTPError as e:
            assert e.code == want, f"{name}: expected {want}, got {e.code}"

    print(f"PASS: the real ./bin/k8g agui-serve process on kind-k8g-lab streamed an AG-UI run to a plain "
          f"client: {len(scan)} events in order (RunStarted, two step pairs, the message, RunFinished), every "
          f"event carrying the run's identity, the lab's real crash-loop finding in the streamed text, the "
          f"incidents request grouped from the same report, the coverage and changes requests answered from "
          f"the same collection, a message outside the closed set ending the run "
          f"with RunError instead of being interpreted, and an unauthenticated or wrongly authenticated "
          f"request refused before any stream began.")
finally:
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
    token_path.unlink(missing_ok=True)
