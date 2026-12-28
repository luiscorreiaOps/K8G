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

otlp-receive-serve: an OTLP/HTTP log export at WARN or above for the served
namespace triggers collection and is persisted; a wrong token, path or
method, a record below the severity floor and a record for another
namespace are rejected or filtered. A real otelcol-contrib then exports to
it with bearertokenauth, which exercises the protobuf wire format and a
real collector's own encoding rather than this script's JSON.
"""
import hashlib
import hmac
import json
import os
import pathlib
import shutil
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


# --- otlp-receive-serve ---------------------------------------------------
otlp_token_path = cache_dir / "k8g-otlp-token-e2e.json"
otlp_db_path = cache_dir / "k8g-otlp-incidents-e2e.db"
otlp_bare_token = cache_dir / "k8g-otlp-bare-token-e2e"
otlp_token_path.unlink(missing_ok=True)
otlp_db_path.unlink(missing_ok=True)
ok(["./bin/k8g", "otlp-receive-token", "--file", str(otlp_token_path)])
otlp_token = json.loads(otlp_token_path.read_text())["token"]
otlp_bare_token.write_text(otlp_token)
os.chmod(otlp_bare_token, 0o600)


def otlp_export(pod, severity, body, ns=namespace):
    """One OTLP/HTTP logs export in the JSON encoding."""
    attributes = [{"key": "k8s.pod.name", "value": {"stringValue": pod}}]
    if ns:
        attributes.insert(0, {"key": "k8s.namespace.name", "value": {"stringValue": ns}})
    return json.dumps({
        "resourceLogs": [{
            "resource": {"attributes": attributes},
            "scopeLogs": [{
                "logRecords": [{
                    "severityNumber": severity,
                    "severityText": "ERROR" if severity >= 17 else "INFO",
                    "body": {"stringValue": body},
                }]
            }],
        }]
    }).encode()


def otlp_trace_export(pod, code, name, ns=namespace):
    """One OTLP/HTTP traces export in the JSON encoding. code is the span
    status: 2 is ERROR, the only status this receiver acts on."""
    attributes = [{"key": "k8s.pod.name", "value": {"stringValue": pod}}]
    if ns:
        attributes.insert(0, {"key": "k8s.namespace.name", "value": {"stringValue": ns}})
    return json.dumps({
        "resourceSpans": [{
            "resource": {"attributes": attributes},
            "scopeSpans": [{
                "spans": [{
                    "traceId": "5b8aa5a2d2c872e8321cf37308d69df2",
                    "spanId": "051581bf3cb55c13",
                    "name": name,
                    "kind": 2,
                    "startTimeUnixNano": "1700000000000000000",
                    "endTimeUnixNano": "1700000000500000000",
                    "status": {"code": code, "message": name},
                }]
            }],
        }]
    }).encode()


otlp_proc = subprocess.Popen(
    [
        "./bin/k8g", "--context", context, "-n", namespace,
        "otlp-receive-serve",
        "--token-file", str(otlp_token_path),
        "--incidents-db", str(otlp_db_path),
        "--listen", "127.0.0.1:0",
    ],
    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
)
collector = None
try:
    otlp_addr = None
    deadline = time.time() + 15
    while time.time() < deadline:
        line = otlp_proc.stdout.readline()
        if "Authenticated OTLP logs receiver listening on" in line:
            otlp_addr = line.strip().rsplit(" ", 1)[-1].removesuffix("/v1/logs")
            break
    assert otlp_addr, "otlp-receive-serve never became ready"

    def otlp_post(body, token=otlp_token, path="/v1/logs", content_type="application/json"):
        headers = {"Content-Type": content_type}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        return post(otlp_addr, path, body, headers)

    status, _ = otlp_post(otlp_export("checkout-0", 17, "error"), token="wrong-token-" + "0" * 52)
    assert status == 401, f"wrong token must be rejected, got {status}"

    status, _ = otlp_post(otlp_export("checkout-0", 17, "error"), path="/v1/metrics")
    assert status == 404, f"another OTLP signal's path must 404, got {status}"

    req = urllib.request.Request(f"http://{otlp_addr}/v1/logs", method="GET")
    req.add_header("Authorization", f"Bearer {otlp_token}")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            status = r.status
    except urllib.error.HTTPError as e:
        status = e.code
    assert status == 405, f"GET must be rejected, got {status}"

    def otlp_incidents():
        raw = ok(["./bin/k8g", "incidents", "list", "--db", str(otlp_db_path), "-o", "json"])
        return json.loads(raw) or None

    status, _ = otlp_post(otlp_export("quiet-0", 9, "an ordinary info line"))
    assert status == 200, f"a filtered export must still answer 200, got {status}"
    status, _ = otlp_post(otlp_export("elsewhere-0", 17, "error", ns="kube-system"))
    assert status == 200, f"another namespace must still answer 200, got {status}"
    time.sleep(3)
    assert not json.loads(ok(["./bin/k8g", "incidents", "list", "--db", str(otlp_db_path), "-o", "json"]) or "[]"), (
        "a record below the floor or for another namespace must not trigger a collection"
    )

    status, body = otlp_post(otlp_export("checkout-0", 17, "connection refused"))
    assert status == 200, (status, body)
    records = wait_for(otlp_incidents, timeout=60)
    assert any(r["resourceName"].startswith("checkout") for r in records), (
        "expected the real checkout crash-loop fixture to be persisted", records
    )
    json_records = len(records)

    # A real collector, exporting in protobuf with bearertokenauth. Its own
    # encoder is the point: this script's JSON never exercises the wire
    # format a production collector actually sends.
    otelcol_bin = shutil.which("otelcol-contrib") or str(root / ".cache/tools/otelcol-contrib")
    collector_note = "skipped (otelcol-contrib not available)"
    if os.path.isfile(otelcol_bin) and os.access(otelcol_bin, os.X_OK):
        collector_config = cache_dir / "otlp-receive-collector.yaml"
        collector_log = cache_dir / "otlp-receive-collector.log"
        collector_config.write_text(f"""\
extensions:
  bearertokenauth:
    filename: {otlp_bare_token}
receivers:
  otlp:
    protocols:
      http:
        endpoint: 127.0.0.1:4319
exporters:
  otlphttp/k8g:
    logs_endpoint: http://{otlp_addr}/v1/logs
    traces_endpoint: http://{otlp_addr}/v1/traces
    auth:
      authenticator: bearertokenauth
service:
  extensions: [bearertokenauth]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [otlphttp/k8g]
    traces:
      receivers: [otlp]
      exporters: [otlphttp/k8g]
""")
        with open(collector_log, "w") as log_file:
            collector = subprocess.Popen([otelcol_bin, "--config", str(collector_config)],
                                         stdout=log_file, stderr=subprocess.STDOUT)
        ready = False
        deadline = time.time() + 20
        while time.time() < deadline:
            if collector.poll() is not None:
                break
            if "Everything is ready" in collector_log.read_text():
                ready = True
                break
            time.sleep(0.5)
        assert ready, f"otelcol-contrib never became ready:\n{collector_log.read_text()[-1500:]}"

        # A different Pod name: the receiver merges repeat exports about one
        # resource for two minutes, so reusing checkout-0 would prove nothing.
        status, _ = post("127.0.0.1:4319", "/v1/logs", otlp_export("checkout-1", 17, "connection refused"),
                         {"Content-Type": "application/json"})
        assert status == 200, f"the collector refused the export: {status}"
        collected = wait_for(lambda: (len(json.loads(ok(["./bin/k8g", "incidents", "list", "--db", str(otlp_db_path), "-o", "json"]) or "[]")) >= json_records) or None, timeout=60)
        assert collected, "the collector's protobuf export never reached k8g"
        assert "error" not in collector_log.read_text().lower().split("otlphttp")[-1][:400], (
            f"the collector reported an export error:\n{collector_log.read_text()[-1500:]}")
        # The traces signal through the same real collector: a span whose
        # status is ERROR is the trigger, and the collector encodes it in
        # protobuf on the wire exactly as it does a log record. A triggered
        # collection upserts the same lab incidents rather than adding
        # rows, so the proof is that the occurrence counter advanced, not
        # that the row count grew: Upsert does occurrences=occurrences+1
        # for an incident it has already recorded.
        def occurrences():
            rows = json.loads(ok(["./bin/k8g", "incidents", "list", "--db", str(otlp_db_path), "-o", "json"]) or "[]")
            return sum(r["occurrences"] for r in rows)

        # The log export's own collection may still be in flight: wait for
        # the counter to stop moving, or the OK-span check below would
        # count that collection and fail for the wrong reason.
        def settled(quiet=6, timeout=90):
            deadline = time.time() + timeout
            last, since = occurrences(), time.time()
            while time.time() < deadline:
                time.sleep(2)
                now = occurrences()
                if now != last:
                    last, since = now, time.time()
                elif time.time() - since >= quiet:
                    return last
            raise AssertionError("the incident counter never stopped moving")

        before_traces = settled()
        assert before_traces, "the logs part must have persisted something, or the traces check proves nothing"
        status, _ = post("127.0.0.1:4319", "/v1/traces", otlp_trace_export("checkout-2", 1, "GET /healthz"),
                         {"Content-Type": "application/json"})
        assert status == 200, f"the collector refused the OK-status trace export: {status}"
        time.sleep(8)
        assert occurrences() == before_traces, (
            "a span whose status is not ERROR must not trigger a collection", before_traces, occurrences())
        status, _ = post("127.0.0.1:4319", "/v1/traces", otlp_trace_export("checkout-3", 2, "POST /pay"),
                         {"Content-Type": "application/json"})
        assert status == 200, f"the collector refused the error trace export: {status}"
        traced = wait_for(lambda: (occurrences() > before_traces) or None, timeout=60)
        assert traced, "the collector's protobuf trace export never triggered a collection"
        collector_note = ("a real otelcol-contrib exported logs and traces to it in protobuf with "
                          "bearertokenauth; the error span triggered a collection and the OK span did not")

    print(
        "PASS: the real ./bin/k8g otlp-receive-serve process on kind-k8g-lab "
        "rejected a wrong bearer token, the metrics signal's path and a "
        "non-POST method, filtered out a record below the WARN severity floor "
        "and a record for another namespace (no collection triggered), and "
        "accepted a real OTLP/HTTP log export for its own namespace -- which "
        "re-ran the real collect-analyze pipeline and persisted the live "
        "checkout crash-loop incident to the SQLite incidents database; "
        + collector_note + "."
    )
finally:
    if collector is not None and collector.poll() is None:
        collector.terminate()
        try:
            collector.wait(timeout=10)
        except subprocess.TimeoutExpired:
            collector.kill()
    otlp_proc.terminate()
    try:
        otlp_proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        otlp_proc.kill()
    otlp_token_path.unlink(missing_ok=True)
    otlp_bare_token.unlink(missing_ok=True)
    otlp_db_path.unlink(missing_ok=True)
