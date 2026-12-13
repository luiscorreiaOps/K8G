#!/usr/bin/env python3
"""Real end-to-end validation of the `k8g plan gitops-pr` flow against a live
Flux CD + Gitea round trip on kind-k8g-lab.

Deploys a disposable Gitea server, lets Flux reconcile a seed Deployment
from a real repository on it, scales the Deployment through a real
gitops-pr branch+PR, merges the PR through Gitea's own REST API, and
confirms Flux reconciles the merge back into the live cluster. Tears down
everything it creates (the gitea/gitops-demo namespaces and the Flux
objects) so repeat runs start clean; never touches any other namespace.
"""
import base64
import json
import os
import pathlib
import secrets
import subprocess
import time
import urllib.error
import urllib.request

root = pathlib.Path(__file__).resolve().parents[1]
os.chdir(root)
assert os.environ.get("KUBECONFIG"), "dedicated lab KUBECONFIG required"
context = "kind-k8g-lab"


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

FLUX_VERSION = "v2.10.2"
flux_ns = run(["kubectl", "--context", context, "get", "namespace", "flux-system"])
if flux_ns.returncode != 0:
    install_path = root / ".cache/lab" / f"flux-install-{FLUX_VERSION}.yaml"
    if not install_path.exists():
        url = f"https://github.com/fluxcd/flux2/releases/download/{FLUX_VERSION}/install.yaml"
        with urllib.request.urlopen(url, timeout=60) as r:
            install_path.write_bytes(r.read())
    kubectl("apply", "-f", str(install_path))
for deploy in (
    "source-controller", "kustomize-controller", "helm-controller",
    "notification-controller", "image-reflector-controller", "image-automation-controller",
):
    kubectl("-n", "flux-system", "wait", "--for=condition=available", f"deployment/{deploy}", "--timeout=120s")

admin_user = "k8gadmin"
admin_password = secrets.token_urlsafe(18)
repo_owner = admin_user
repo_name = "gitops-demo"
app_namespace = "gitops-demo"

pf = None
try:
    kubectl("apply", "-f", "examples/lab/gitops/gitea.yaml")
    kubectl("-n", "gitea", "rollout", "status", "deployment/gitea", "--timeout=120s")

    pod = kubectl("-n", "gitea", "get", "pod", "-l", "app=gitea", "-o", "jsonpath={.items[0].metadata.name}").strip()
    kubectl(
        "-n", "gitea", "exec", pod, "--",
        "su", "git", "-c",
        "gitea admin user create --config /data/gitea/conf/app.ini "
        f"--username {admin_user} --password '{admin_password}' "
        "--email admin@example.com --admin --must-change-password=false",
    )

    pf = subprocess.Popen(
        ["kubectl", "--context", context, "-n", "gitea", "port-forward", "deployment/gitea", "0:3000"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    port = None
    deadline = time.time() + 15
    while time.time() < deadline:
        line = pf.stdout.readline()
        if "Forwarding from 127.0.0.1" in line:
            port = int(line.strip().split(":")[-1].split()[0])
            break
    assert port, "gitea port-forward never became ready"
    base_url = f"http://127.0.0.1:{port}"

    def api(path, method="GET", body=None, token=None, auth=None):
        req = urllib.request.Request(f"{base_url}{path}", method=method)
        if token:
            req.add_header("Authorization", f"token {token}")
        if auth:
            basic = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
            req.add_header("Authorization", f"Basic {basic}")
        if body is not None:
            req.data = json.dumps(body).encode()
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                raw = r.read()
                return r.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as e:
            raw = e.read()
            return e.code, (json.loads(raw) if raw else None)

    status, body = None, None
    deadline = time.time() + 30
    while time.time() < deadline:
        try:
            status, body = api(
                f"/api/v1/users/{admin_user}/tokens",
                "POST",
                {"name": "k8g-e2e", "scopes": ["write:repository", "write:user"]},
                auth=(admin_user, admin_password),
            )
            break
        except urllib.error.URLError:
            time.sleep(1)
    assert status == 201, (status, body)
    token = body["sha1"]

    status, repo = api(
        "/api/v1/user/repos",
        "POST",
        {"name": repo_name, "auto_init": True, "default_branch": "main", "private": False},
        token=token,
    )
    assert status == 201, (status, repo)

    seed_manifest = f"""apiVersion: v1
kind: Namespace
metadata:
  name: {app_namespace}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: {app_namespace}
spec:
  replicas: 1
  selector:
    matchLabels:
      app: web
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
        - name: web
          image: nginx:1.27-alpine
          ports:
            - containerPort: 80
"""
    status, _ = api(
        f"/api/v1/repos/{repo_owner}/{repo_name}/contents/deployment.yaml",
        "POST",
        {
            "message": "add web deployment",
            "content": base64.b64encode(seed_manifest.encode()).decode(),
            "branch": "main",
        },
        token=token,
    )
    assert status == 201, status

    run(["kubectl", "--context", context, "-n", "flux-system", "delete", "secret", "gitea-creds", "--ignore-not-found"])
    kubectl(
        "-n", "flux-system", "create", "secret", "generic", "gitea-creds",
        f"--from-literal=username={admin_user}", f"--from-literal=password={token}",
    )
    flux_objects = f"""apiVersion: source.toolkit.fluxcd.io/v1
kind: GitRepository
metadata:
  name: {repo_name}
  namespace: flux-system
spec:
  interval: 15s
  url: http://gitea.gitea.svc.cluster.local:3000/{repo_owner}/{repo_name}.git
  ref:
    branch: main
  secretRef:
    name: gitea-creds
---
apiVersion: kustomize.toolkit.fluxcd.io/v1
kind: Kustomization
metadata:
  name: {repo_name}
  namespace: flux-system
spec:
  interval: 15s
  path: "./"
  prune: true
  sourceRef:
    kind: GitRepository
    name: {repo_name}
  targetNamespace: {app_namespace}
"""
    p = run(["kubectl", "--context", context, "apply", "-f", "-"], input=flux_objects)
    assert p.returncode == 0, p.stderr

    def wait_ready(kind, name, namespace, timeout=60):
        deadline = time.time() + timeout
        while time.time() < deadline:
            readiness = kubectl(
                "-n", namespace, "get", kind, name,
                "-o", 'jsonpath={.status.conditions[?(@.type=="Ready")].status}',
            ).strip()
            if readiness == "True":
                return
            time.sleep(2)
        raise AssertionError(f"{kind}/{name} never became Ready")

    wait_ready("gitrepository", repo_name, "flux-system")
    wait_ready("kustomization", repo_name, "flux-system")
    kubectl("-n", app_namespace, "rollout", "status", "deployment/web", "--timeout=60s")

    labels = json.loads(kubectl("-n", app_namespace, "get", "deployment", "web", "-o", "jsonpath={.metadata.labels}"))
    assert "kustomize.toolkit.fluxcd.io/name" in labels, labels
    before_replicas = int(kubectl("-n", app_namespace, "get", "deployment", "web", "-o", "jsonpath={.spec.replicas}"))
    assert before_replicas == 1, before_replicas

    bundle_path = root / ".cache/lab/gitops-e2e-bundle.json"
    bundle_path.unlink(missing_ok=True)
    ok([
        "./bin/k8g", "scan", "--context", context, "-n", app_namespace,
        "--export", str(bundle_path), "-o", "json",
    ])

    creds_path = root / ".cache/lab/gitops-e2e-creds.json"
    creds_path.write_text(json.dumps({"username": admin_user, "token": token}))
    creds_path.chmod(0o600)

    out = ok([
        "./bin/k8g", "plan", "gitops-pr", "deployment/web",
        "--context", context, "-n", app_namespace,
        "--file", str(bundle_path),
        "--repo-url", f"{base_url}/{repo_owner}/{repo_name}.git",
        "--base-branch", "main",
        "--credentials-file", str(creds_path),
        "--author-name", "k8g lab", "--author-email", "lab@example.invalid",
        "--replicas", "2",
        "--pr-owner", repo_owner, "--pr-repo", repo_name, "--pr-host-url", base_url,
        "-o", "json",
    ])
    result = json.loads(out)
    assert result["pushed"] is True, result
    pr_number = result["pullRequestNumber"]
    assert pr_number, result

    status, merged = api(
        f"/api/v1/repos/{repo_owner}/{repo_name}/pulls/{pr_number}/merge",
        "POST",
        {"Do": "merge"},
        token=token,
    )
    assert 200 <= status < 300, (status, merged)

    after_replicas = before_replicas
    deadline = time.time() + 60
    while time.time() < deadline:
        after_replicas = int(kubectl("-n", app_namespace, "get", "deployment", "web", "-o", "jsonpath={.spec.replicas}"))
        if after_replicas == 2:
            break
        time.sleep(3)
    assert after_replicas == 2, "Flux never reconciled the merged scale-up"
    kubectl("-n", app_namespace, "rollout", "status", "deployment/web", "--timeout=60s")

    print(
        "PASS: real Flux CD + Gitea round trip on kind-k8g-lab -- gitops-pr "
        "pushed a branch, opened a real pull request, the merge was "
        "reconciled by Flux, and the live Deployment scaled from 1 to 2 "
        "replicas."
    )
finally:
    if pf is not None:
        pf.terminate()
        pf.wait(timeout=10)
    run(["kubectl", "--context", context, "-n", "flux-system", "delete", "kustomization", repo_name, "--ignore-not-found"])
    run(["kubectl", "--context", context, "-n", "flux-system", "delete", "gitrepository", repo_name, "--ignore-not-found"])
    run(["kubectl", "--context", context, "-n", "flux-system", "delete", "secret", "gitea-creds", "--ignore-not-found"])
    run(["kubectl", "--context", context, "delete", "namespace", app_namespace, "--ignore-not-found"])
    run(["kubectl", "--context", context, "delete", "-f", "examples/lab/gitops/gitea.yaml", "--ignore-not-found"])
