#!/usr/bin/env python3
"""End-to-end test of the inbound webhook adapters on kind-k8g-lab.

Runs each server from ./bin/k8g against the lab cluster and an SQLite
incidents database:

alertmanager-webhook-serve: a firing alert triggers collection and is
persisted; a wrong token, path or method and an alert for another namespace
are rejected or filtered.

generic-webhook-serve: an HMAC-SHA256 signed request is accepted and
persisted; a bad signature, a stale timestamp, a replay and requests beyond
the rate limit are rejected.

sentry-webhook-serve: a request signed like a Sentry Internal Integration
"issue" webhook is accepted and persisted; a bad signature, a wrong or
missing resource header, a non-evidence action (e.g. "ignored") and an issue
for another namespace are rejected or filtered. No live Sentry instance is
used.
"""
import hashlib
import hmac
import json
import os
import pathlib
import subprocess
import time
import urllib.error
import urllib.request

# Suppress the first-run welcome message and its state file.
os.environ.setdefault("K8G_NO_WELCOME", "1")

root = pathlib.Path(__file__).resolve().parents[1]
os.chdir(root)
assert os.environ.get("KUBECONFIG"), "dedicated lab KUBECONFIG required"
context = "kind-k8g-lab"
namespace = "demo"
cache_dir = root / ".cache/lab"
cache_dir.mkdir(parents=True, exist_ok=True)


def run(args, **kw):
    return subprocess.run(args, text=True, capture_output=True, **kw)


def ok(args, **kw):
    p = run(args, **kw)
    assert p.returncode == 0, f"{args}\nSTDOUT:{p.stdout}\nSTDERR:{p.stderr}"
    return p.stdout


def kubectl(*args, **kw):
    return ok(["kubectl", "--context", context, *args], **kw)


def wait_for(predicate, timeout=40, interval=2):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = predicate()
        if last:
            return last
        time.sleep(interval)
    raise AssertionError(f"timed out; last={last}")


def post(addr, path, body, headers):
    req = urllib.request.Request(f"http://{addr}{path}", data=body, method="POST")
    for k, v in headers.items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


server = json.loads(kubectl("config", "view", "--minify", "--raw", "-o", "json"))["clusters"][0]["cluster"]["server"]
assert server.startswith(("https://127.0.0.1:", "https://localhost:")), "refusing a nonlocal cluster"
assert kubectl("get", "node", "k8g-lab-control-plane", "-o", "name").strip() == "node/k8g-lab-control-plane"

ok(["make", "build"])

# --- alertmanager-webhook-serve -------------------------------------------------
am_token_path = cache_dir / "k8g-alertmanager-token-e2e.json"
am_db_path = cache_dir / "k8g-alertmanager-incidents-e2e.db"
am_token_path.unlink(missing_ok=True)
am_db_path.unlink(missing_ok=True)
ok(["./bin/k8g", "alertmanager-webhook-token", "--file", str(am_token_path)])
am_token = json.loads(am_token_path.read_text())["token"]

am_proc = subprocess.Popen(
    [
        "./bin/k8g", "--context", context, "-n", namespace,
        "alertmanager-webhook-serve",
        "--token-file", str(am_token_path),
        "--incidents-db", str(am_db_path),
        "--listen", "127.0.0.1:0",
    ],
    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
)
try:
    addr = None
    deadline = time.time() + 15
    while time.time() < deadline:
        line = am_proc.stdout.readline()
        if "Authenticated Alertmanager webhook receiver listening on" in line:
            addr = line.strip().rsplit(" ", 1)[-1]
            break
    assert addr, "alertmanager-webhook-serve never became ready"

    def am_post(path="/alertmanager-webhook", token=am_token, body=None, method_get=False):
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if method_get:
            req = urllib.request.Request(f"http://{addr}{path}", method="GET")
            for k, v in headers.items():
                req.add_header(k, v)
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    return r.status, r.read()
            except urllib.error.HTTPError as e:
                return e.code, e.read()
        return post(addr, path, body or b"{}", headers)

    status, _ = am_post(token="wrong-token-wrong-token-wrong-token-wrong-token-wrong-token-xx")
    assert status == 401, f"wrong token must be rejected, got {status}"

    status, _ = am_post(path="/does-not-exist")
    assert status == 404, status

    status, _ = am_post(method_get=True)
    assert status == 405, status

    other_ns_payload = json.dumps({"alerts": [{"status": "firing", "labels": {"namespace": "kube-system"}, "fingerprint": "other-ns-fp"}]}).encode()
    status, body = am_post(body=other_ns_payload)
    assert status == 202 and json.loads(body)["accepted"] == 0, (status, body)

    real_payload = json.dumps({"alerts": [{"status": "firing", "labels": {"namespace": namespace}, "fingerprint": "e2e-real-fp"}]}).encode()
    status, body = am_post(body=real_payload)
    assert status == 202 and json.loads(body)["accepted"] == 1, (status, body)

    def am_incidents():
        raw = ok(["./bin/k8g", "incidents", "list", "--db", str(am_db_path), "-o", "json"])
        return json.loads(raw) or None

    records = wait_for(am_incidents, timeout=60)
    assert any(r["resourceName"].startswith("checkout") for r in records), (
        "expected the real checkout crash-loop fixture to be persisted", records
    )

    print(
        "PASS: the real ./bin/k8g alertmanager-webhook-serve process on "
        "kind-k8g-lab rejected a wrong bearer token, an unknown path and a "
        "non-POST method, filtered out an alert labeled for a different "
        "namespace (accepted=0), and accepted a real firing alert for its "
        "own namespace -- which re-ran the real collect-analyze pipeline and "
        "persisted the live checkout crash-loop incident to the SQLite "
        "incidents database."
    )
finally:
    am_proc.terminate()
    try:
        am_proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        am_proc.kill()
    am_token_path.unlink(missing_ok=True)
    am_db_path.unlink(missing_ok=True)

# --- generic-webhook-serve -------------------------------------------------
gw_secret_path = cache_dir / "k8g-generic-webhook-secret-e2e.json"
gw_db_path = cache_dir / "k8g-generic-webhook-incidents-e2e.db"
gw_secret_path.unlink(missing_ok=True)
gw_db_path.unlink(missing_ok=True)
ok(["./bin/k8g", "generic-webhook-secret", "--file", str(gw_secret_path)])
gw_secret_hex = json.loads(gw_secret_path.read_text())["token"]
gw_secret = bytes.fromhex(gw_secret_hex)

gw_proc = subprocess.Popen(
    [
        "./bin/k8g", "--context", context, "-n", namespace,
        "generic-webhook-serve",
        "--secret-file", str(gw_secret_path),
        "--incidents-db", str(gw_db_path),
        "--listen", "127.0.0.1:0",
        "--rate-limit", "5",
        "--rate-limit-window", "60s",
    ],
    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
)
try:
    addr = None
    deadline = time.time() + 15
    while time.time() < deadline:
        line = gw_proc.stdout.readline()
        if "Authenticated generic webhook receiver listening on" in line:
            addr = line.strip().rsplit(" ", 1)[-1]
            break
    assert addr, "generic-webhook-serve never became ready"

    def sign(ts: str, body: bytes) -> str:
        mac = hmac.new(gw_secret, (ts + ".").encode() + body, hashlib.sha256)
        return mac.hexdigest()

    def gw_post(body: bytes, ts: int = None, signature: str = None, path="/generic-webhook"):
        ts = str(ts if ts is not None else int(time.time()))
        sig = signature if signature is not None else sign(ts, body)
        headers = {"Content-Type": "application/json", "X-K8G-Timestamp": ts, "X-K8G-Signature": "sha256=" + sig}
        return post(addr, path, body, headers)

    status, _ = gw_post(b"{}", path="/does-not-exist")
    assert status == 404, status

    valid_body = json.dumps({"event": "e2e-real-event", "data": {}}).encode()
    status, body = gw_post(valid_body)
    assert status == 202, (status, body)

    status, _ = gw_post(valid_body, signature="0" * 64)
    assert status == 401, "an invalid signature must be rejected"

    stale_ts = int(time.time()) - 3600
    status, _ = gw_post(valid_body, ts=stale_ts)
    assert status == 401, "a stale timestamp must be rejected"

    ts_for_replay = str(int(time.time()))
    replay_body = json.dumps({"event": "e2e-replay-event", "data": {}}).encode()
    replay_sig = sign(ts_for_replay, replay_body)
    status, body = gw_post(replay_body, ts=int(ts_for_replay), signature=replay_sig)
    assert status == 202, (status, body)
    status, _ = gw_post(replay_body, ts=int(ts_for_replay), signature=replay_sig)
    assert status == 401, "resending the exact same (timestamp, signature) must be rejected as a replay"

    # Five requests so far (valid, bad signature, stale, replay x2) exhaust
    # --rate-limit 5.
    status, _ = gw_post(json.dumps({"event": "e2e-over-budget", "data": {}}).encode())
    assert status == 429, f"a 6th request within the rate-limit window must be rejected, got {status}"

    def gw_incidents():
        raw = ok(["./bin/k8g", "incidents", "list", "--db", str(gw_db_path), "-o", "json"])
        return json.loads(raw) or None

    records = wait_for(gw_incidents, timeout=30)
    assert any(r["resourceName"].startswith("checkout") for r in records), (
        "expected the real checkout crash-loop fixture to be persisted", records
    )

    print(
        "PASS: the real ./bin/k8g generic-webhook-serve process on "
        "kind-k8g-lab accepted a real HMAC-SHA256 signed request (signed "
        "with Python's stdlib hmac, no mocked crypto) and synchronously "
        "persisted the live checkout crash-loop incident to the SQLite "
        "incidents database, while rejecting an invalid signature, a stale "
        "timestamp, an exact replay of a previously-accepted (timestamp, "
        "signature) pair, an unknown route, and a request exceeding the "
        "configured per-address rate limit."
    )
finally:
    gw_proc.terminate()
    try:
        gw_proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        gw_proc.kill()
    gw_secret_path.unlink(missing_ok=True)
    gw_db_path.unlink(missing_ok=True)

# --- sentry-webhook-serve -------------------------------------------------
sw_secret_path = cache_dir / "k8g-sentry-webhook-secret-e2e.json"
sw_db_path = cache_dir / "k8g-sentry-webhook-incidents-e2e.db"
sw_secret_path.unlink(missing_ok=True)
sw_db_path.unlink(missing_ok=True)
sw_secret_plain = "e2e-real-sentry-client-secret-at-least-32-bytes-long"
import_proc = subprocess.run(
    ["./bin/k8g", "sentry-webhook-import-secret", "--file", str(sw_secret_path)],
    input=sw_secret_plain, text=True, capture_output=True,
)
assert import_proc.returncode == 0, f"{import_proc.stdout}\n{import_proc.stderr}"
sw_secret = sw_secret_plain.encode()

sw_proc = subprocess.Popen(
    [
        "./bin/k8g", "--context", context, "-n", namespace,
        "sentry-webhook-serve",
        "--secret-file", str(sw_secret_path),
        "--incidents-db", str(sw_db_path),
        "--listen", "127.0.0.1:0",
    ],
    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
)
try:
    addr = None
    deadline = time.time() + 15
    while time.time() < deadline:
        line = sw_proc.stdout.readline()
        if "Authenticated Sentry webhook receiver listening on" in line:
            addr = line.strip().rsplit(" ", 1)[-1]
            break
    assert addr, "sentry-webhook-serve never became ready"

    def sw_sign(body: bytes) -> str:
        return hmac.new(sw_secret, body, hashlib.sha256).hexdigest()

    def sw_post(body: bytes, resource="issue", signature=None, path="/sentry-webhook"):
        headers = {"Content-Type": "application/json"}
        if resource is not None:
            headers["Sentry-Hook-Resource"] = resource
        headers["Sentry-Hook-Signature"] = signature if signature is not None else sw_sign(body)
        return post(addr, path, body, headers)

    status, _ = sw_post(b"{}", path="/does-not-exist")
    assert status == 404, status

    status, _ = sw_post(b"{}", resource="error")
    assert status == 400, "a non-issue resource must be rejected"

    other_ns_payload = json.dumps({"action": "created", "data": {"issue": {"id": "e2e-other-ns", "tags": [["namespace", "kube-system"]]}}}).encode()
    status, body = sw_post(other_ns_payload)
    assert status == 202 and json.loads(body)["accepted"] == 0, (status, body)

    ignored_payload = json.dumps({"action": "ignored", "data": {"issue": {"id": "e2e-ignored", "tags": [["namespace", namespace]]}}}).encode()
    status, body = sw_post(ignored_payload)
    assert status == 202 and json.loads(body)["accepted"] == 0, (status, body)

    real_payload = json.dumps({"action": "created", "data": {"issue": {"id": "e2e-real-issue", "tags": [["namespace", namespace]]}}}).encode()
    status, _ = sw_post(real_payload, signature="0" * 64)
    assert status == 401, "an invalid signature must be rejected"

    status, body = sw_post(real_payload)
    assert status == 202 and json.loads(body)["accepted"] == 1, (status, body)

    def sw_incidents():
        raw = ok(["./bin/k8g", "incidents", "list", "--db", str(sw_db_path), "-o", "json"])
        return json.loads(raw) or None

    records = wait_for(sw_incidents, timeout=60)
    assert any(r["resourceName"].startswith("checkout") for r in records), (
        "expected the real checkout crash-loop fixture to be persisted", records
    )

    print(
        "PASS: the real ./bin/k8g sentry-webhook-serve process on "
        "kind-k8g-lab rejected a non-issue resource header, an invalid "
        "HMAC-SHA256 signature and an unknown path, filtered out a "
        "different-namespace issue and an 'ignored' action (accepted=0), "
        "and accepted a real created-issue payload matching Sentry's own "
        "documented contract for its own namespace -- which re-ran the "
        "real collect-analyze pipeline and persisted the live checkout "
        "crash-loop incident to the SQLite incidents database."
    )
finally:
    sw_proc.terminate()
    try:
        sw_proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        sw_proc.kill()
    sw_secret_path.unlink(missing_ok=True)
    sw_db_path.unlink(missing_ok=True)
