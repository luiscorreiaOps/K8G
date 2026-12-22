#!/usr/bin/env python3
"""End-to-end test of the remediation lifecycle in the disposable lab.

Provisions the k8g-action-lab/scale-demo fixture with short-lived isolated
identities and runs the signed plan, approve, preflight, execute, verify and
revoke cycle against kind-k8g-lab. Touches no other cluster, namespace or
workload.
"""
import hashlib
import hmac
import http.server
import json
import os
import pathlib
import secrets
import subprocess
import threading
import time

# Suppress the first-run welcome message and its state file.
os.environ.setdefault("K8G_NO_WELCOME", "1")

root = pathlib.Path(__file__).resolve().parents[1]
os.chdir(root)
assert os.environ.get("KUBECONFIG"), "dedicated lab KUBECONFIG required"
context = "kind-k8g-lab"
namespace = "k8g-action-lab"
deployment = "scale-demo"


def run(args, **kw):
    return subprocess.run(args, text=True, capture_output=True, **kw)


def ok(args, **kw):
    p = run(args, **kw)
    assert p.returncode == 0, f"{args}\nSTDOUT:{p.stdout}\nSTDERR:{p.stderr}"
    return p.stdout


def replicas():
    return int(
        ok(
            [
                "kubectl",
                "--context",
                context,
                "-n",
                namespace,
                "get",
                f"deployment/{deployment}",
                "-o",
                "jsonpath={.spec.replicas}",
            ]
        )
    )


creds = json.loads(ok(["python3", "scripts/lab-remediation-setup.py"]))
executor_kc = creds["executorKubeconfig"]
verifier_kc = creds["verifierKubeconfig"]
assert replicas() == 1, "fixture must start at one replica"

run_id = f"remediation-e2e-{int(time.time())}"
authority = root / ".cache/lab" / run_id
plan_path = root / ".cache/lab" / f"{run_id}-plan.json"
approval_path = root / ".cache/lab" / f"approval-{run_id}.json"

# Loopback audit sink that accepts only correctly signed records.
sink_secret = secrets.token_hex(32)
sink_secret_path = root / ".cache/lab" / f"{run_id}-audit-sink.secret"
sink_secret_path.write_text(sink_secret + "\n")
sink_secret_path.chmod(0o600)
shipped = []


class AuditReceiver(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        want = "sha256=" + hmac.new(sink_secret.encode(), body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(self.headers.get("X-K8G-Signature", ""), want):
            self.send_response(401)
            self.end_headers()
            return
        event = json.loads(body)
        assert event["event"] == "remediation-audit", event
        shipped.append(event["data"])
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass


sink = http.server.ThreadingHTTPServer(("127.0.0.1", 0), AuditReceiver)
threading.Thread(target=sink.serve_forever, daemon=True).start()
sink_url = f"http://127.0.0.1:{sink.server_address[1]}/audit"

ok(
    [
        "./bin/k8g",
        "plan",
        "scale",
        f"deployment/{deployment}",
        "--context",
        context,
        "-n",
        namespace,
        "--replicas",
        "2",
        "--export",
        str(plan_path),
        "-o",
        "json",
    ]
)
plan = json.loads(plan_path.read_text())
assert plan["beforeReplicas"] == 1 and plan["afterReplicas"] == 2
assert plan["execution"] == "not-authorized" and plan["dryRun"] == "not-performed"

init_out = json.loads(
    ok(
        [
            "./bin/k8g",
            "lab-remediate",
            "init",
            "--enable-lab",
            "--directory",
            str(authority),
            "--namespace",
            namespace,
            "--target",
            f"Deployment/{deployment}:scale:1:2",
            "--executor-kubeconfig",
            executor_kc,
            "--verifier-kubeconfig",
            verifier_kc,
        ]
    )
)
policy_path = init_out["policy"]
key_path = init_out["signingKey"]
original_revision = json.loads(pathlib.Path(policy_path).read_text())["revision"]

ok(
    [
        "./bin/k8g",
        "lab-remediate",
        "approve",
        "--plan",
        str(plan_path),
        "--policy",
        policy_path,
        "--key",
        key_path,
        "--confirm-plan",
        plan["id"],
        "--out",
        str(approval_path),
    ]
)

preflight = json.loads(
    ok(
        [
            "./bin/k8g",
            "lab-remediate",
            "preflight",
            "--plan",
            str(plan_path),
            "--policy",
            policy_path,
            "--executor-kubeconfig",
            executor_kc,
            "--verifier-kubeconfig",
            verifier_kc,
        ]
    )
)
assert preflight["status"] == "dry-run-passed" and preflight["dryRunPassed"]
assert not preflight["applyAttempted"] and not preflight["approvalVerified"]
assert replicas() == 1, "preflight must never mutate the live target"

execute_args = [
    "./bin/k8g",
    "lab-remediate",
    "execute",
    "--audit-sink-url",
    sink_url,
    "--audit-sink-secret-file",
    str(sink_secret_path),
    "--plan",
    str(plan_path),
    "--policy",
    policy_path,
    "--approval",
    str(approval_path),
    "--executor-kubeconfig",
    executor_kc,
    "--verifier-kubeconfig",
    verifier_kc,
]
execution = json.loads(ok(execute_args))
assert execution["status"] == "verified" and execution["verified"]
assert execution["approvalVerified"] and execution["identitiesVerified"]
assert execution["dryRunPassed"] and execution["applyAttempted"]
assert execution["verificationSamples"] >= 3
assert execution["observedReplicas"] == 2 and execution["availableReplicas"] == 2
assert replicas() == 2, "live target did not actually reach two replicas"

# Every record of this execution reached the sink signed and chained.
stages = [c["name"].split(execution["attemptID"] + "-", 1)[1].removesuffix(".json") for c in shipped]
assert stages[:1] == ["intent"] and "before-apply" in stages and stages[-1] == "result", stages
for prev, cur in zip(shipped, shipped[1:]):
    assert cur["prevHash"] == prev["sha256"], "shipped records must chain"
for c in shipped:
    assert hashlib.sha256(c["record"].encode()).hexdigest() == c["sha256"], c["name"]
    assert json.loads(c["record"])["attemptID"] == execution["attemptID"]

replay = run(execute_args)
assert replay.returncode == 4, f"replaying a consumed approval must exit 4 (denied by policy), got {replay.returncode}"
replay_result = json.loads(replay.stdout)
assert replay_result["status"] == "denied" and replay_result["stage"] == "nonce"
assert replicas() == 2, "denied replay must not touch the live target again"

status = json.loads(ok(["./bin/k8g", "lab-remediate", "status", "--policy", policy_path]))
assert status["consumedApprovals"] >= 1
assert any(r["status"] == "verified" for r in status["results"])

sink.shutdown()
sink_secret_path.unlink()

ok(["./bin/k8g", "lab-remediate", "revoke", "--policy", policy_path])
revoked_policy = json.loads(pathlib.Path(policy_path).read_text())
assert revoked_policy["enabled"] is False
assert revoked_policy["revision"] != original_revision

denied_after_revoke = run(
    [
        "./bin/k8g",
        "lab-remediate",
        "preflight",
        "--plan",
        str(plan_path),
        "--policy",
        policy_path,
        "--executor-kubeconfig",
        executor_kc,
        "--verifier-kubeconfig",
        verifier_kc,
    ]
)
assert denied_after_revoke.returncode == 4, f"a revoked policy must deny (exit 4) even a dry-run preflight, got {denied_after_revoke.returncode}"

print(
    "PASS: real disposable-lab remediation lifecycle on kind-k8g-lab — "
    "plan drafted from live evidence, preflight dry-run left replicas at 1, "
    "signed execution scaled scale-demo 1->2 with "
    f"{execution['verificationSamples']} independent verification samples, "
    f"{len(shipped)} audit records shipped signed and chained to the external "
    "sink, a replayed approval was denied (consumed nonce), and revoke disabled "
    "the policy and rejected a further preflight."
)
