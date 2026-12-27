#!/usr/bin/env python3
"""End-to-end test of --otel-endpoint against a local OTLP/HTTP collector.

Runs otelcol-contrib with a file exporter, runs k8g against kind-k8g-lab
(scan: k8g.collect span) and a local fixture (replay/investigate: analyze and
investigate spans), then checks the exported spans and metrics. A zero exit
code alone is not trusted because a dropped export still exits 0.
"""
import json
import os
import pathlib
import shutil
import subprocess
import time

os.environ.setdefault("K8G_NO_WELCOME", "1")

root = pathlib.Path(__file__).resolve().parents[1]
os.chdir(root)

otelcol_bin = shutil.which("otelcol-contrib") or str(root / ".cache/tools/otelcol-contrib")
assert os.path.isfile(otelcol_bin) and os.access(otelcol_bin, os.X_OK), (
    f"otelcol-contrib not found at {otelcol_bin!r} or on PATH -- cache a real "
    "build at .cache/tools/otelcol-contrib (the official Docker images for "
    "v0.116.0 were found broken in this sandbox: dynamically linked against "
    "a base layer with no libc, so extract the binary from the image layer "
    "instead of running the container)"
)

workdir = root / ".cache/otel-e2e"
workdir.mkdir(parents=True, exist_ok=True)
config_path = workdir / "config.yaml"
output_path = workdir / "output.jsonl"
log_path = workdir / "collector.log"
output_path.unlink(missing_ok=True)
log_path.unlink(missing_ok=True)

config_path.write_text(
    f"""\
receivers:
  otlp:
    protocols:
      http:
        endpoint: 127.0.0.1:4318
exporters:
  file:
    path: {output_path}
service:
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [file]
    metrics:
      receivers: [otlp]
      exporters: [file]
    logs:
      receivers: [otlp]
      exporters: [file]
"""
)


def run(args, **kw):
    return subprocess.run(args, text=True, capture_output=True, **kw)


def ok(args, **kw):
    p = run(args, **kw)
    assert p.returncode == 0, f"{args}\nSTDOUT:{p.stdout}\nSTDERR:{p.stderr}"
    return p.stdout


collector = None
try:
    with open(log_path, "w") as log_file:
        collector = subprocess.Popen([otelcol_bin, "--config", str(config_path)], stdout=log_file, stderr=subprocess.STDOUT)

    deadline = time.time() + 15
    ready = False
    while time.time() < deadline:
        if collector.poll() is not None:
            break
        if "Everything is ready" in log_path.read_text():
            ready = True
            break
        time.sleep(0.5)
    assert ready, f"otelcol-contrib never became ready:\n{log_path.read_text()}"

    ok(["./bin/k8g", "replay", "--file", "testdata/replay.json", "--otel-endpoint", "http://127.0.0.1:4318", "-o", "json"])
    ok(
        [
            "./bin/k8g",
            "investigate",
            "deployment/checkout",
            "--file",
            "testdata/replay.json",
            "--otel-endpoint",
            "http://127.0.0.1:4318",
            "--max-steps",
            "2",
            "-o",
            "json",
        ]
    )

    # --otel-logs mirrors K8G's own log events. The local stderr of this run
    # is kept so the exported bodies can be compared with it: the contract is
    # that a collector receives exactly the lines written locally, never a
    # reconstruction that could escape redaction.
    logs_run = run([
        "./bin/k8g", "replay", "--file", "testdata/replay.json",
        "--otel-endpoint", "http://127.0.0.1:4318", "--otel-logs",
        "--log-level", "debug", "-o", "json",
    ])
    assert logs_run.returncode == 0, f"replay --otel-logs exited {logs_run.returncode}: {logs_run.stderr}"
    local_log_lines = [l for l in logs_run.stderr.splitlines() if l.strip()]
    assert local_log_lines, "replay --log-level debug wrote no local log lines to compare against"

    kubeconfig = os.environ.get("KUBECONFIG")
    if kubeconfig:
        context = "kind-k8g-lab"
        server = json.loads(
            run(["kubectl", "--context", context, "config", "view", "--minify", "--raw", "-o", "json"]).stdout
        )["clusters"][0]["cluster"]["server"]
        assert server.startswith(("https://127.0.0.1:", "https://localhost:")), "refusing a nonlocal cluster"
        ok(
            [
                "./bin/k8g",
                "scan",
                "--context",
                context,
                "-n",
                "demo",
                "--otel-endpoint",
                "http://127.0.0.1:4318",
                "-o",
                "json",
            ]
        )
        expect_collect_span = True
    else:
        expect_collect_span = False

    time.sleep(2)
    collector.terminate()
    try:
        collector.wait(timeout=10)
    except subprocess.TimeoutExpired:
        collector.kill()
        collector.wait(timeout=10)
    collector = None

    span_names = set()
    metric_names = set()
    log_bodies = []
    log_severities = set()
    with open(output_path) as f:
        lines = [l for l in f if l.strip()]
    assert lines, f"otelcol-contrib never wrote any OTLP records to {output_path}"
    for line in lines:
        doc = json.loads(line)
        for rs in doc.get("resourceSpans", []):
            for ss in rs.get("scopeSpans", []):
                for span in ss.get("spans", []):
                    span_names.add(span["name"])
        for rm in doc.get("resourceMetrics", []):
            for sm in rm.get("scopeMetrics", []):
                for m in sm.get("metrics", []):
                    metric_names.add(m["name"])
        for rl in doc.get("resourceLogs", []):
            for sl in rl.get("scopeLogs", []):
                for record in sl.get("logRecords", []):
                    body = record.get("body", {}).get("stringValue")
                    if body is not None:
                        log_bodies.append(body)
                    if record.get("severityText"):
                        log_severities.add(record["severityText"])

    expected_spans = {"k8g.analyze", "k8g.replay", "k8g.investigate"}
    if expect_collect_span:
        expected_spans |= {"k8g.scan", "k8g.collect"}
    missing_spans = expected_spans - span_names
    assert not missing_spans, f"missing spans {missing_spans}, got {span_names}"

    expected_metrics = {"k8g.runs", "k8g.findings.count", "k8g.investigate.runs"}
    missing_metrics = expected_metrics - metric_names
    assert not missing_metrics, f"missing metrics {missing_metrics}, got {metric_names}"

    assert log_bodies, f"--otel-logs exported no log records; collector log:\n{log_path.read_text()[-2000:]}"
    exported = {b.strip() for b in log_bodies}
    matched = [l for l in local_log_lines if l.strip() in exported]
    assert matched, (
        "no exported log body matched a line K8G wrote locally; "
        f"local sample {local_log_lines[:2]}, exported sample {list(exported)[:2]}"
    )
    assert log_severities <= {"debug", "info", "warn", "error"}, f"unexpected severities {log_severities}"

    print(
        f"PASS: real OTLP/HTTP export over --otel-endpoint to a live otelcol-contrib "
        f"collector -- {len(lines)} OTLP record(s) decoded, spans {sorted(span_names)}, "
        f"metrics {sorted(metric_names)}"
        + f", {len(log_bodies)} log record(s) over --otel-logs with severities {sorted(log_severities)} "
        f"({len(matched)} of {len(local_log_lines)} local lines matched byte for byte)"
        + (" (including a real kind-k8g-lab k8g.collect span)" if expect_collect_span else " (file-only; set KUBECONFIG to also exercise k8g.collect against kind-k8g-lab)")
    )
finally:
    if collector is not None and collector.poll() is None:
        collector.terminate()
        try:
            collector.wait(timeout=10)
        except subprocess.TimeoutExpired:
            collector.kill()
