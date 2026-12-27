#!/usr/bin/env python3
"""End-to-end test of the remediation cluster guard against a real API server.

Creates its own namespace (k8g-guard-e2e) with executor and verifier
ServiceAccounts and fixtures, runs 'lab-remediate init', applies the
cluster-guard.yaml it writes, and checks that:

  - every operation's admission rule lets the executor make exactly that
    change, within its bounds, and nothing else (direct PATCH as the
    executor, server-side dry-run);
  - the executor cannot write any other object, even with wider RBAC;
  - a legitimate execute verifies with the guard check on;
  - a widened policy is refused at the dry-run by the API server, and by
    the guard check before that;
  - execute refuses when the guard is missing, unreadable or edited.

Everything it creates (namespace, cluster-scoped guard objects, temporary
credentials) is deleted at the end. Set K8G_E2E_CONTEXT and K8G_E2E_NODE to
run it on another disposable kind cluster; the API server must be loopback.
"""
import base64
import json
import os
import pathlib
import shutil
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

os.environ.setdefault("K8G_NO_WELCOME", "1")
root = pathlib.Path(__file__).resolve().parents[1]
os.chdir(root)
assert os.environ.get("KUBECONFIG"), "dedicated lab KUBECONFIG required"
context = os.environ.get("K8G_E2E_CONTEXT", "kind-k8g-lab")
node = os.environ.get("K8G_E2E_NODE", "k8g-lab-control-plane")
ns = "k8g-guard-e2e"
guard_name = f"k8g-executor-guard-{ns}"
k8g = str(root / "bin/k8g")
kubectl = ["kubectl", "--context", context]


def run(args, **kw):
    return subprocess.run(args, text=True, capture_output=True, **kw)


def ok(args, **kw):
    p = run(args, **kw)
    assert p.returncode == 0, f"{args}\nSTDOUT:{p.stdout}\nSTDERR:{p.stderr}"
    return p.stdout


source = json.loads(ok(kubectl + ["config", "view", "--minify", "--raw", "-o", "json"]))
cluster = source["clusters"][0]
server = cluster["cluster"]["server"]
if urlparse(server).scheme != "https" or urlparse(server).hostname not in ("127.0.0.1", "localhost", "::1"):
    raise SystemExit("Refusing non-loopback lab API")
ok(kubectl + ["get", "node", node])

work = pathlib.Path(tempfile.mkdtemp(prefix="cluster-guard-e2e-", dir=root / ".cache/lab" if (root / ".cache/lab").is_dir() else None))
work.chmod(0o700)
results = []


def check(name, condition, detail=""):
    results.append((name, condition))
    print(("PASS " if condition else "FAIL ") + name + (f": {detail}" if detail else ""))
    assert condition, f"{name}: {detail}"


def fixtures():
    """The lab example, moved to its own namespace and node, without the
    hand-written executor Role (the guard provides it), plus extra targets."""
    text = (root / "examples/lab/remediation.yaml").read_text()
    text = text.replace("k8g-action-lab", ns).replace("k8g-lab-control-plane", node)
    docs = [d for d in text.split("\n---\n") if d.strip()]
    keep = []
    for d in docs:
        if ("kind: Role\n" in d or "kind: RoleBinding\n" in d) and "name: executor\n" in d:
            continue
        keep.append(d)
    deployment = next(d for d in docs if "kind: Deployment" in d and "name: scale-demo\n" in d)
    for name in ("restart-only", "not-a-target", "hpa-target"):
        keep.append(deployment.replace("scale-demo", name))
    return "\n---\n".join(keep) + "\n"


hpa_manifest = f"""apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: hpa-demo
  namespace: {ns}
  labels:
    k8g.io/action-lab: "true"
spec:
  scaleTargetRef: {{apiVersion: apps/v1, kind: Deployment, name: hpa-target}}
  minReplicas: 1
  maxReplicas: 2
  metrics:
  - type: Resource
    resource: {{name: cpu, target: {{type: Utilization, averageUtilization: 80}}}}
"""


def kubeconfig(account):
    token = ok(kubectl + ["-n", ns, "create", "token", account, "--duration=30m"]).strip()
    config = {
        "apiVersion": "v1", "kind": "Config", "clusters": [cluster],
        "users": [{"name": account, "user": {"token": token}}],
        "contexts": [{"name": context, "context": {"cluster": cluster["name"], "user": account, "namespace": ns}}],
        "current-context": context,
    }
    path = work / f"{account}.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(config, f)
    return str(path), token


paths = {
    "deploy": "/apis/apps/v1/namespaces/%s/deployments/" % ns,
    "sts": "/apis/apps/v1/namespaces/%s/statefulsets/" % ns,
    "ds": "/apis/apps/v1/namespaces/%s/daemonsets/" % ns,
    "hpa": "/apis/autoscaling/v2/namespaces/%s/horizontalpodautoscalers/" % ns,
}


def executor_request(token, method, path, body=None, content_type="application/merge-patch+json", dry_run=True):
    ca = cluster["cluster"].get("certificate-authority-data")
    ctx = ssl.create_default_context(cadata=base64.b64decode(ca).decode())
    url = server + path + ("?dryRun=All" if dry_run else "")
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"Authorization": "Bearer " + token, "Content-Type": content_type})
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=20) as r:
            return r.status, ""
    except urllib.error.HTTPError as e:
        message = json.loads(e.read() or b"{}").get("message", "")
        return e.code, message


def patch_case(token, name, expect, obj, patch, json_patch=False):
    kind, target = obj.split("/", 1)
    status, message = executor_request(token, "PATCH", paths[kind] + target, patch, "application/json-patch+json" if json_patch else "application/merge-patch+json")
    got = "allow" if status == 200 else "deny"
    check(f"guard {'allows' if expect == 'allow' else 'refuses'} {name}", got == expect, f"HTTP {status} {message[:160]}")
    return message


def plan_execute(lab, plan_args, *extra):
    plan = work / "plan.json"
    approval = work / "approval.json"
    for f in (plan, approval):
        f.unlink(missing_ok=True)
    ok([k8g, "plan", *plan_args, "-n", ns, "--context", context, "--export", str(plan)])
    plan_id = json.loads(plan.read_text())["id"]
    ok([k8g, "lab-remediate", "approve", "--plan", str(plan), "--policy", str(lab / "policy.json"), "--key", str(lab / "approver-key.json"), "--confirm-plan", plan_id, "--out", str(approval)])
    p = run([k8g, "lab-remediate", "execute", "--lab-context", context, "--plan", str(plan), "--policy", str(lab / "policy.json"), "--approval", str(approval),
             "--executor-kubeconfig", executor_kc, "--verifier-kubeconfig", verifier_kc, "--execution-timeout", "2m", *extra])
    result = json.loads(p.stdout) if p.stdout.strip() else {}
    return p.returncode, result


def init(lab, *targets):
    args = [k8g, "lab-remediate", "init", "--enable-lab", "--directory", str(lab), "--namespace", ns, "--lab-context", context, "--lab-node", node,
            "--executor-kubeconfig", executor_kc, "--verifier-kubeconfig", verifier_kc]
    for t in targets:
        args += ["--target", t]
    p = run(args)
    assert p.returncode == 0, p.stderr
    return p


def cleanup():
    run(kubectl + ["delete", "validatingadmissionpolicybinding,validatingadmissionpolicy", guard_name, "--ignore-not-found", "--wait=false"])
    run(kubectl + ["delete", "clusterrole,clusterrolebinding", "-l", f"k8g.io/cluster-guard={ns}", "--ignore-not-found"])
    for name in (f"{ns}-verifier", f"{ns}-self-identity"):
        run(kubectl + ["delete", "clusterrole,clusterrolebinding", name, "--ignore-not-found"])
    run(kubectl + ["delete", "namespace", ns, "--ignore-not-found", "--wait=false"])
    shutil.rmtree(work, ignore_errors=True)


try:
    cleanup_first = run(kubectl + ["get", "namespace", ns])
    assert cleanup_first.returncode != 0, f"namespace {ns} already exists; delete it first"
    manifest = work / "fixtures.yaml"
    manifest.write_text(fixtures())
    ok(kubectl + ["apply", "-f", str(manifest)])
    for d in ("scale-demo", "restart-only", "not-a-target"):
        ok(kubectl + ["-n", ns, "rollout", "status", f"deployment/{d}", "--timeout=180s"])
    ok(kubectl + ["-n", ns, "rollout", "status", "statefulset/scale-demo-sts", "--timeout=180s"])
    ok(kubectl + ["-n", ns, "rollout", "status", "daemonset/restart-demo-ds", "--timeout=180s"])
    executor_kc, executor_token = kubeconfig("executor")
    verifier_kc, _ = kubeconfig("verifier")

    # Phase 1: workload operations.
    lab1 = work / "lab1"
    p = init(lab1, "Deployment/scale-demo:restart,fix-probe,bump-memory-limit,bump-cpu-limit,bump-cpu-request,bump-memory-request,scale:1:3",
             "Deployment/restart-only:restart", "StatefulSet/scale-demo-sts:restart,scale:1:3", "DaemonSet/restart-demo-ds:restart")
    guard_file = lab1 / "cluster-guard.yaml"
    check("init writes the cluster guard privately", guard_file.is_file() and (guard_file.stat().st_mode & 0o077) == 0)
    check("init tells how to apply it", "kubectl apply -f " + str(guard_file) in p.stderr)
    check("init reports the guard path", json.loads(p.stdout).get("clusterGuard") == str(guard_file))

    code, result = plan_execute(lab1, ["restart", "deployment/restart-only"], "--require-cluster-guard=on")
    check("execute refuses before the guard is applied", code == 4 and result.get("stage") == "cluster-guard" and "cluster-guard.yaml" in result.get("detail", ""), result.get("detail", ""))

    ok(kubectl + ["apply", "-f", str(guard_file)])
    time.sleep(2)
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    restart = {"spec": {"template": {"metadata": {"annotations": {"kubectl.kubernetes.io/restartedAt": ts}}}}}
    c0 = "/spec/template/spec/containers/0"
    t = executor_token
    patch_case(t, "restart of a Deployment", "allow", "deploy/scale-demo", restart)
    patch_case(t, "restart of a StatefulSet", "allow", "sts/scale-demo-sts", restart)
    patch_case(t, "restart of a DaemonSet", "allow", "ds/restart-demo-ds", restart)
    patch_case(t, "restart with another template annotation", "deny", "deploy/scale-demo",
               {"spec": {"template": {"metadata": {"annotations": {"kubectl.kubernetes.io/restartedAt": ts, "extra": "x"}}}}})
    patch_case(t, "restart with a template label", "deny", "deploy/restart-only",
               {"spec": {"template": {"metadata": {"labels": {"extra": "x"}, "annotations": {"kubectl.kubernetes.io/restartedAt": ts}}}}})
    patch_case(t, "scale within bounds", "allow", "deploy/scale-demo", {"spec": {"replicas": 3}})
    patch_case(t, "scale above the declared maximum", "deny", "deploy/scale-demo", {"spec": {"replicas": 4}})
    patch_case(t, "StatefulSet scale within bounds", "allow", "sts/scale-demo-sts", {"spec": {"replicas": 2}})
    patch_case(t, "StatefulSet scale above the maximum", "deny", "sts/scale-demo-sts", {"spec": {"replicas": 9}})
    patch_case(t, "scale of a restart-only target", "deny", "deploy/restart-only", {"spec": {"replicas": 2}})
    patch_case(t, "image change on a target", "deny", "deploy/scale-demo", [{"op": "replace", "path": c0 + "/image", "value": "busybox:latest"}], True)
    patch_case(t, "scale together with an image change", "deny", "deploy/scale-demo",
               [{"op": "replace", "path": "/spec/replicas", "value": 2}, {"op": "replace", "path": c0 + "/image", "value": "busybox:latest"}], True)
    patch_case(t, "fix-probe within the ceiling", "allow", "deploy/scale-demo", [{"op": "replace", "path": c0 + "/livenessProbe/failureThreshold", "value": 5}], True)
    patch_case(t, "fix-probe above the ceiling", "deny", "deploy/scale-demo", [{"op": "replace", "path": c0 + "/livenessProbe/failureThreshold", "value": 11}], True)
    patch_case(t, "fix-probe with another probe field", "deny", "deploy/scale-demo",
               [{"op": "replace", "path": c0 + "/livenessProbe/failureThreshold", "value": 5}, {"op": "replace", "path": c0 + "/livenessProbe/periodSeconds", "value": 99}], True)
    patch_case(t, "fix-probe on a restart-only target", "deny", "deploy/restart-only", [{"op": "replace", "path": c0 + "/livenessProbe/failureThreshold", "value": 5}], True)
    patch_case(t, "memory limit raise", "allow", "deploy/scale-demo", [{"op": "replace", "path": c0 + "/resources/limits/memory", "value": "48Mi"}], True)
    patch_case(t, "memory limit above the ceiling", "deny", "deploy/scale-demo", [{"op": "replace", "path": c0 + "/resources/limits/memory", "value": "5Gi"}], True)
    patch_case(t, "memory limit removed", "deny", "deploy/scale-demo", [{"op": "remove", "path": c0 + "/resources/limits/memory"}], True)
    patch_case(t, "memory limit with a CPU limit change", "deny", "deploy/scale-demo",
               [{"op": "replace", "path": c0 + "/resources/limits/memory", "value": "48Mi"}, {"op": "replace", "path": c0 + "/resources/limits/cpu", "value": "2"}], True)
    patch_case(t, "CPU request raise", "allow", "deploy/scale-demo", [{"op": "replace", "path": c0 + "/resources/requests/cpu", "value": "15m"}], True)
    patch_case(t, "CPU limit raise", "allow", "deploy/scale-demo", [{"op": "replace", "path": c0 + "/resources/limits/cpu", "value": "150m"}], True)
    patch_case(t, "CPU limit above the ceiling", "deny", "deploy/scale-demo", [{"op": "replace", "path": c0 + "/resources/limits/cpu", "value": "9"}], True)
    patch_case(t, "CPU limit removed", "deny", "deploy/scale-demo", [{"op": "remove", "path": c0 + "/resources/limits/cpu"}], True)
    patch_case(t, "CPU limit on a restart-only target", "deny", "deploy/restart-only", [{"op": "replace", "path": c0 + "/resources/limits/cpu", "value": "150m"}], True)
    patch_case(t, "memory request raise", "allow", "deploy/scale-demo", [{"op": "replace", "path": c0 + "/resources/requests/memory", "value": "12Mi"}], True)
    patch_case(t, "memory request with a command change", "deny", "deploy/scale-demo",
               [{"op": "replace", "path": c0 + "/resources/requests/memory", "value": "12Mi"}, {"op": "replace", "path": c0 + "/command", "value": ["sh"]}], True)
    patch_case(t, "new container env", "deny", "deploy/scale-demo", [{"op": "add", "path": c0 + "/env", "value": [{"name": "A", "value": "b"}]}], True)
    patch_case(t, "pod ServiceAccount change", "deny", "deploy/scale-demo", {"spec": {"template": {"spec": {"serviceAccountName": "default"}}}})
    patch_case(t, "object label", "deny", "deploy/scale-demo", {"metadata": {"labels": {"extra": "x"}}})
    patch_case(t, "object annotation", "deny", "deploy/scale-demo", {"metadata": {"annotations": {"extra": "x"}}})
    patch_case(t, "Deployment strategy field", "deny", "deploy/scale-demo", {"spec": {"minReadySeconds": 30}})
    patch_case(t, "target outside the Role", "deny", "deploy/not-a-target", {"spec": {"replicas": 2}})

    # The admission policy holds even if the executor gets wider RBAC.
    ok(kubectl + ["-n", ns, "create", "role", "wide", "--verb=patch,delete,create", "--resource=deployments,configmaps,deployments/scale"])
    ok(kubectl + ["-n", ns, "create", "rolebinding", "wide", "--role=wide", f"--serviceaccount={ns}:executor"])
    time.sleep(1)
    msg = patch_case(t, "with wider RBAC, a non-target Deployment", "deny", "deploy/not-a-target", {"spec": {"replicas": 2}})
    check("the refusal comes from the admission policy", "k8g cluster guard" in msg, msg[:160])
    status, msg = executor_request(t, "DELETE", paths["deploy"] + "scale-demo", content_type="application/json")
    check("guard denies deleting a target with wider RBAC", status == 403 and "k8g cluster guard" in msg, msg[:160])
    status, msg = executor_request(t, "POST", f"/api/v1/namespaces/{ns}/configmaps", {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "x"}}, "application/json")
    check("guard denies creating another object with wider RBAC", status == 403 and "k8g cluster guard" in msg, msg[:160])
    status, msg = executor_request(t, "PATCH", paths["deploy"] + "scale-demo/scale", {"spec": {"replicas": 2}})
    check("guard denies the scale subresource with wider RBAC", status == 403 and "k8g cluster guard" in msg, msg[:160])
    ok(kubectl + ["-n", ns, "delete", "rolebinding,role", "wide"])

    code, result = plan_execute(lab1, ["restart", "deployment/restart-only"], "--allow-remote-endpoint", "127.0.0.1", "--require-audit-sink=off")
    check("legitimate restart verifies with the guard required by default for a remote endpoint",
          code == 0 and result.get("status") == "verified" and result.get("clusterGuardVerified") is True, json.dumps(result)[:300])

    # A policy widened by its own holder: the guard in the cluster still
    # allows only restart on restart-only.
    lab2 = work / "lab2"
    init(lab2, "Deployment/restart-only:restart,scale:1:3")
    code, result = plan_execute(lab2, ["scale", "deployment/restart-only", "--replicas", "2"], "--require-cluster-guard=off")
    check("widened scale is refused by the API server at the dry-run",
          code == 4 and result.get("stage") == "dry-run" and "refused by the cluster guard" in result.get("detail", ""), result.get("detail", ""))
    code, result = plan_execute(lab2, ["scale", "deployment/restart-only", "--replicas", "2"], "--allow-remote-endpoint", "127.0.0.1", "--require-audit-sink=off")
    check("widened scale is refused by the guard check first",
          code == 4 and result.get("stage") == "cluster-guard" and "different policy" in result.get("detail", ""), result.get("detail", ""))
    replicas = ok(kubectl + ["-n", ns, "get", "deployment/restart-only", "-o", "jsonpath={.spec.replicas}"])
    check("the widened target was not scaled", replicas == "1", replicas)

    # Missing, unreadable or edited guard.
    lab3 = work / "lab3"
    init(lab3, "Deployment/restart-only:restart")
    ok(kubectl + ["apply", "-f", str(lab3 / "cluster-guard.yaml")])
    ok(kubectl + ["delete", "clusterrolebinding", guard_name + "-reader"])
    time.sleep(1)
    code, result = plan_execute(lab3, ["restart", "deployment/restart-only"], "--require-cluster-guard=on")
    check("execute refuses when the verifier cannot read the guard", code == 4 and "may not read" in result.get("detail", ""), result.get("detail", ""))
    ok(kubectl + ["apply", "-f", str(lab3 / "cluster-guard.yaml")])
    ok(kubectl + ["patch", "validatingadmissionpolicy", guard_name, "--type=json", "-p", '[{"op":"replace","path":"/spec/validations/1/expression","value":"true"}]'])
    code, result = plan_execute(lab3, ["restart", "deployment/restart-only"], "--require-cluster-guard=on")
    check("execute refuses an edited guard", code == 4 and "changed in the cluster" in result.get("detail", ""), result.get("detail", ""))
    ok(kubectl + ["apply", "-f", str(lab3 / "cluster-guard.yaml")])
    ok(kubectl + ["delete", "validatingadmissionpolicybinding", guard_name])
    code, result = plan_execute(lab3, ["restart", "deployment/restart-only"], "--require-cluster-guard=on")
    check("execute refuses without the binding", code == 4 and "not found" in result.get("detail", ""), result.get("detail", ""))

    # Phase 2: raise-hpa-max on its own policy (an HPA in the namespace
    # blocks the workload operations above).
    hpa = work / "hpa.yaml"
    hpa.write_text(hpa_manifest)
    ok(kubectl + ["apply", "-f", str(hpa)])
    lab4 = work / "lab4"
    init(lab4, "HorizontalPodAutoscaler/hpa-demo:raise-hpa-max:2:6")
    ok(kubectl + ["apply", "-f", str(lab4 / "cluster-guard.yaml")])
    time.sleep(2)
    patch_case(t, "HPA maxReplicas within bounds", "allow", "hpa/hpa-demo", {"spec": {"maxReplicas": 4}})
    patch_case(t, "HPA maxReplicas above the maximum", "deny", "hpa/hpa-demo", {"spec": {"maxReplicas": 7}})
    patch_case(t, "HPA minReplicas", "deny", "hpa/hpa-demo", {"spec": {"minReplicas": 2}})
    patch_case(t, "HPA scale target change", "deny", "hpa/hpa-demo",
               [{"op": "replace", "path": "/spec/maxReplicas", "value": 4}, {"op": "replace", "path": "/spec/scaleTargetRef/name", "value": "scale-demo"}], True)
    patch_case(t, "Deployment restart under the HPA-only guard", "deny", "deploy/scale-demo", restart)
finally:
    cleanup()

print(f"cluster guard e2e: {sum(1 for _, c in results if c)}/{len(results)} checks passed")
