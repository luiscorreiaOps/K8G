#!/usr/bin/env python3
"""Real end-to-end validation of the disposable-lab remediation lifecycle.

Provisions only the k8g-action-lab/scale-demo fixture with fresh short-lived
isolated identities, then exercises the real signed plan/approve/preflight/
execute/verify/revoke cycle against the live kind-k8g-lab cluster. Never
targets any other cluster, namespace or workload.
"""
import json
import os
import pathlib
import subprocess
import time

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

replay = run(execute_args)
assert replay.returncode == 4, f"replaying a consumed approval must exit 4 (denied by policy), got {replay.returncode}"
replay_result = json.loads(replay.stdout)
assert replay_result["status"] == "denied" and replay_result["stage"] == "nonce"
assert replicas() == 2, "denied replay must not touch the live target again"

status = json.loads(ok(["./bin/k8g", "lab-remediate", "status", "--policy", policy_path]))
assert status["consumedApprovals"] >= 1
assert any(r["status"] == "verified" for r in status["results"])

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
    "a replayed approval was denied (consumed nonce), and revoke disabled the "
    "policy and rejected a further preflight."
)
