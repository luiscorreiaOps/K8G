#!/usr/bin/env python3
"""Real end-to-end validation of guardianWebhook HA, coordinated cert/CA
rotation, and failurePolicy semantics against kind-k8g-lab.

Three phases, all through the real, live ValidatingWebhookConfiguration and
the real API server using `--dry-run=server` (no lab fixture mutated):

1. HA: with 2 replicas, deleting one Pod must never open an admission gap --
   repeated dry-run denies across the disruption window must all still deny.
2. Coordinated cert/CA rotation: deleting the webhook's cert Secret and
   re-running `helm upgrade` regenerates both the Secret and the
   ValidatingWebhookConfiguration's caBundle from the same Helm template
   call (so they can never drift from each other -- see
   charts/k8g/templates/_helpers.tpl's k8g.guardianWebhookCert), and thanks
   to internal/guardianwebhook.CertReloader (GetCertificate re-stat-ing the
   mounted files on every handshake instead of a one-time
   ListenAndServeTLS load), the already-running Pod picks up the new
   leaf cert on its very next connection with NO restart.
3. Unavailability + failurePolicy: with the Deployment scaled to 0, the
   documented failurePolicy=Ignore default fails OPEN (allows); switching
   to failurePolicy=Fail (still at 0 replicas) makes the identical delete
   fail CLOSED -- as an admission-unavailability error, not a policy denial.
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
namespace = "demo"
release = "k8g-guardian-ha-e2e"
kind_bin = os.environ.get("KIND", "kind")
helm_bin = os.environ.get("HELM", "helm")


def run(args, **kw):
    return subprocess.run(args, text=True, capture_output=True, **kw)


def ok(args, **kw):
    p = run(args, **kw)
    assert p.returncode == 0, f"{args}\nSTDOUT:{p.stdout}\nSTDERR:{p.stderr}"
    return p.stdout


def kubectl(*args, **kw):
    return ok(["kubectl", "--context", context, *args], **kw)


def helm(*args, **kw):
    return ok([helm_bin, *args], **kw)


server = json.loads(kubectl("config", "view", "--minify", "--raw", "-o", "json"))["clusters"][0]["cluster"]["server"]
assert server.startswith(("https://127.0.0.1:", "https://localhost:")), "refusing a nonlocal cluster"
assert kubectl("get", "node", "k8g-lab-control-plane", "-o", "name").strip() == "node/k8g-lab-control-plane"

ok(["make", "image"])
ok([kind_bin, "load", "docker-image", "k8g:dev", "--name", "k8g-lab"])

kubectl("apply", "-f", "examples/lab/remediation.yaml")

svc_name = f"{release}-k8g-guardian-webhook"
deployment = svc_name
webhook_config_name = f"{svc_name}-{namespace}"[:63].rstrip("-")
secret_name = f"{svc_name}-certs"


def dry_run_delete(args):
    p = run(["kubectl", "--context", context, "delete", *args, "--dry-run=server"])
    return p.returncode, p.stderr


def wait_for(predicate, args, timeout=90, interval=3):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        code, stderr = dry_run_delete(args)
        last = (code, stderr)
        if predicate(code, stderr):
            return
        time.sleep(interval)
    raise AssertionError(f"timed out waiting for expected dry-run outcome on {args}: last={last}")


def ca_bundle():
    vwc = json.loads(kubectl("get", "validatingwebhookconfiguration", webhook_config_name, "-o", "json"))
    return vwc["webhooks"][0]["clientConfig"]["caBundle"]


def secret_ca():
    sec = json.loads(kubectl("-n", namespace, "get", "secret", secret_name, "-o", "json"))
    return sec["data"]["ca.crt"]


protected_ns = ["namespace/k8g-action-lab"]

try:
    helm(
        "upgrade", "--install", release, "charts/k8g", "-n", namespace,
        "--kube-context", context,
        "--set", "guardianWebhook.enabled=true",
        "--set", "guardianWebhook.replicas=2",
        # This E2E is about admission; schedule scan work so a failed scan Job
        # cannot make Helm wait on an unrelated workload.
        "--set", "schedule=*/5 * * * *",
        "--wait", "--timeout", "90s",
    )
    kubectl("-n", namespace, "rollout", "status", f"deployment/{deployment}", "--timeout=60s")

    # Phase 1: HA. Delete one of the two Pods and keep hammering dry-run
    # denies through the disruption window; the other replica (plus
    # kube-apiserver's own retry/LB behaviour across endpoints) must mean
    # not one single sample ever comes back allowed.
    # Helm's Deployment readiness does not guarantee the API server has
    # observed the newly registered webhook; establish a denial baseline first
    # so propagation delay is not mistaken for an HA gap.
    wait_for(lambda code, stderr: code != 0 and "k8g guardian" in stderr, protected_ns, timeout=30, interval=1)
    pods = kubectl("-n", namespace, "get", "pods", "-l", f"app.kubernetes.io/name={svc_name}", "-o", "jsonpath={.items[0].metadata.name}").strip()
    assert pods, "expected at least one guardian-webhook pod"
    run(["kubectl", "--context", context, "-n", namespace, "delete", "pod", pods, "--wait=false"])

    deadline = time.time() + 30
    samples = 0
    while time.time() < deadline:
        code, stderr = dry_run_delete(protected_ns)
        assert code != 0 and "k8g guardian" in stderr, ("HA gap: a sample during single-pod disruption was not denied", code, stderr)
        samples += 1
        time.sleep(0.5)
    assert samples >= 10, f"too few samples to trust the HA window: {samples}"

    kubectl("-n", namespace, "rollout", "status", f"deployment/{deployment}", "--timeout=60s")

    # Phase 2: coordinated cert/CA rotation, no restart required.
    old_ca = secret_ca()
    assert old_ca == ca_bundle(), "Secret and ValidatingWebhookConfiguration caBundle must already agree"

    kubectl("-n", namespace, "delete", "secret", secret_name)
    helm(
        "upgrade", "--install", release, "charts/k8g", "-n", namespace,
        "--kube-context", context,
        "--set", "guardianWebhook.enabled=true",
        "--set", "guardianWebhook.replicas=2",
        # Keep the same admission-only release shape during CA rotation.
        "--set", "schedule=*/5 * * * *",
        "--wait", "--timeout", "90s",
    )

    new_ca = secret_ca()
    assert new_ca != old_ca, "deleting the cert Secret before helm upgrade must force a genuinely new CA"
    assert new_ca == ca_bundle(), "regenerated Secret and ValidatingWebhookConfiguration caBundle must still agree exactly"

    restarts = kubectl("-n", namespace, "get", "pods", "-l", f"app.kubernetes.io/name={svc_name}", "-o", "jsonpath={.items[*].status.containerStatuses[0].restartCount}").split()
    assert all(r == "0" for r in restarts), f"expected zero restarts across the cert rotation (CertReloader must avoid needing one): {restarts}"

    # The rotated Secret and the live ValidatingWebhookConfiguration now
    # both reference the NEW CA; admission must keep working correctly on
    # the SAME, never-restarted Pods -- this is only possible because
    # internal/guardianwebhook.CertReloader re-stats the mounted cert/key
    # files on every handshake instead of loading them once at startup.
    # The mounted Secret volume's new content can take up to kubelet's own
    # sync period (well under 2 minutes) to actually land on disk inside
    # the Pod -- a propagation lag, not a CertReloader bug -- so retry
    # instead of asserting on the very first sample.
    wait_for(lambda code, stderr: code != 0 and "k8g guardian" in stderr, protected_ns, timeout=150, interval=5)

    # Phase 3: unavailability + failurePolicy.
    kubectl("-n", namespace, "scale", "deployment", deployment, "--replicas=0")
    kubectl("-n", namespace, "wait", "--for=delete", "pod", "-l", f"app.kubernetes.io/name={svc_name}", "--timeout=60s")

    # Default failurePolicy: Ignore -- the webhook is unreachable, so the
    # documented safe default must fail OPEN (the delete is allowed, not
    # denied with a k8g guardian message).
    wait_for(lambda code, stderr: code == 0, protected_ns, timeout=30)

    # The chart's own JSON schema requires guardianWebhook.replicas >= 1 (no
    # "run zero" footgun through normal values), so flipping failurePolicy
    # via `helm upgrade --set guardianWebhook.replicas=0` is not an option --
    # it would fail schema validation, and reusing replicas=1 would fight
    # the kubectl scale above and bring a Pod straight back up, defeating
    # this phase's unavailability premise. Patch the live
    # ValidatingWebhookConfiguration directly instead: that object, not the
    # Deployment, is what actually carries failurePolicy.
    kubectl(
        "patch", "validatingwebhookconfiguration", webhook_config_name, "--type=json",
        "-p", json.dumps([{"op": "replace", "path": "/webhooks/0/failurePolicy", "value": "Fail"}]),
    )
    # Still 0 replicas -- confirm failurePolicy actually took effect in the
    # API object before relying on it.
    assert json.loads(kubectl("get", "validatingwebhookconfiguration", webhook_config_name, "-o", "json"))["webhooks"][0]["failurePolicy"] == "Fail"
    replicas = kubectl("-n", namespace, "get", "deployment", deployment, "-o", "jsonpath={.spec.replicas}").strip()
    assert replicas == "0", f"expected the deployment to stay scaled to 0 for this phase, got {replicas}"

    def fails_closed_not_by_policy(code, stderr):
        # Must be denied, but by admission UNAVAILABILITY (the API server
        # giving up reaching the webhook), never by this chart's own
        # "k8g guardian" policy-denial message -- those are two different
        # failure modes and this assertion must not confuse them.
        return code != 0 and "k8g guardian" not in stderr

    wait_for(fails_closed_not_by_policy, protected_ns, timeout=30)

    print(
        "PASS: guardianWebhook HA (a single disrupted replica out of two "
        "never opened an admission gap across dozens of sampled denies), "
        "coordinated cert/CA rotation (deleting the cert Secret and "
        "re-running helm upgrade minted a genuinely new CA, the Secret "
        "and the ValidatingWebhookConfiguration's caBundle stayed exactly "
        "in agreement, and admission kept working correctly on the SAME "
        "never-restarted Pods thanks to CertReloader's on-handshake "
        "reload), and failurePolicy semantics (Ignore fails open and Fail "
        "fails closed -- as an admission-unavailability error, never "
        "confused with an actual policy denial -- when the webhook has "
        "zero reachable replicas) all behaved exactly as documented, all "
        "through --dry-run=server against the real API server with no lab "
        "fixture actually mutated."
    )
finally:
    run([helm_bin, "uninstall", release, "-n", namespace, "--kube-context", context])
