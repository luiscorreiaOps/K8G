#!/usr/bin/env python3
"""End-to-end test of `k8g guardian watch-audit-log` against a local audit log.

Covers checkpointed resume across restarts, a trailing incomplete line left
for the next tick, one signal per newly completed line, and re-ingestion
after rotation to a shorter file. Needs no cluster.
"""
import json
import pathlib
import subprocess
import tempfile

import os
# Suppress the first-run welcome message and its state file.
os.environ.setdefault("K8G_NO_WELCOME", "1")

BIN = "./bin/k8g"


def event(verb, user, object_ref=None, impersonated=None, code=200):
    e = {
        "stage": "ResponseComplete",
        "verb": verb,
        "user": {"username": user},
        "requestReceivedTimestamp": "2026-01-01T00:00:00Z",
        "responseStatus": {"code": code},
    }
    if object_ref is not None:
        e["objectRef"] = object_ref
    if impersonated is not None:
        e["impersonatedUser"] = {"username": impersonated}
    return json.dumps(e)


def tick(audit_log, checkpoint):
    p = subprocess.run(
        [BIN, "guardian", "watch-audit-log", "--audit-log", str(audit_log),
         "--checkpoint-file", str(checkpoint), "--interval", "1s", "--samples", "1"],
        capture_output=True, text=True,
    )
    assert p.returncode == 0, f"stdout={p.stdout!r} stderr={p.stderr!r}"
    lines = [json.loads(l) for l in p.stdout.splitlines() if l.strip()]
    return lines


rbac_change = event("update", "alice", {"apiGroup": "rbac.authorization.k8s.io", "resource": "clusterroles", "name": "cluster-admin"})
impersonation = event("get", "alice", {"resource": "pods", "namespace": "demo", "name": "secret-pod"}, impersonated="bob", code=403)
exec_call = event("create", "carol", {"resource": "pods", "subresource": "exec", "namespace": "demo", "name": "web-0"}, code=101)
rbac_change_2 = event("create", "dave", {"apiGroup": "rbac.authorization.k8s.io", "resource": "rolebindings", "namespace": "demo", "name": "new-binding"})
rbac_change_rotated = event("delete", "erin", {"apiGroup": "rbac.authorization.k8s.io", "resource": "rolebindings", "namespace": "demo", "name": "rotated-binding"})

with tempfile.TemporaryDirectory(prefix="k8g-guardian-audit-e2e-") as d:
    audit_log = pathlib.Path(d) / "audit.log"
    checkpoint = pathlib.Path(d) / "checkpoint.json"

    # Tick 1: two events already in the log before ingestion starts.
    audit_log.write_text(rbac_change + "\n" + impersonation + "\n")
    signals = tick(audit_log, checkpoint)
    categories = sorted(s["category"] for s in signals)
    assert categories == ["impersonation-detected", "rbac-rule-change"], categories
    offset_after_1 = json.loads(checkpoint.read_text())["offset"]
    assert offset_after_1 == len(audit_log.read_bytes())

    # Tick 2: no new content, so a restarted process reports nothing.
    signals = tick(audit_log, checkpoint)
    assert signals == [], signals
    assert json.loads(checkpoint.read_text())["offset"] == offset_after_1

    # Tick 3: one new complete line yields exactly one signal.
    with audit_log.open("a") as f:
        f.write(exec_call + "\n")
    signals = tick(audit_log, checkpoint)
    assert [s["category"] for s in signals] == ["exec-attach-portforward"], signals
    offset_after_3 = json.loads(checkpoint.read_text())["offset"]
    assert offset_after_3 == len(audit_log.read_bytes())

    # Tick 4: a line without its trailing newline is left unread and the
    # checkpoint does not move.
    with audit_log.open("a") as f:
        f.write(rbac_change_2)
    signals = tick(audit_log, checkpoint)
    assert signals == [], signals
    assert json.loads(checkpoint.read_text())["offset"] == offset_after_3

    # Tick 5: the newline arrives and the line yields exactly one signal.
    with audit_log.open("a") as f:
        f.write("\n")
    signals = tick(audit_log, checkpoint)
    assert [s["category"] for s in signals] == ["rbac-rule-change"], signals
    assert "new-binding" in signals[0]["explanation"]
    offset_after_5 = json.loads(checkpoint.read_text())["offset"]
    assert offset_after_5 == len(audit_log.read_bytes())

    # Tick 6: rotation to a shorter file restarts ingestion from its
    # beginning.
    audit_log.write_text(rbac_change_rotated + "\n")
    assert len(audit_log.read_bytes()) < offset_after_5
    signals = tick(audit_log, checkpoint)
    assert [s["category"] for s in signals] == ["rbac-rule-change"], signals
    assert "rotated-binding" in signals[0]["explanation"]
    assert json.loads(checkpoint.read_text())["offset"] == len(audit_log.read_bytes())

print("PASS: real checkpointed watch-audit-log resume, trailing-partial-line deferral, and rotation restart")
