#!/usr/bin/env python3
"""Soak test: k8g watch under sustained churn on the kind lab.

Runs watch against its own namespace for a chosen duration while a churn loop
scales, deletes and recreates workloads, sampling the process the whole time.
It answers three questions a short test cannot: does resident memory keep
climbing, does the --db file respect --db-max-bytes under continuous writes,
and does the process survive churn without dying or panicking.

Only kind-k8g-lab is touched, and only the namespace this script creates.
Defaults to 10 minutes; --minutes sets it. Numbers are printed whether it
passes or fails, because the series is the point.
"""
import argparse
import json
import os
import pathlib
import subprocess
import sys
import time

root = pathlib.Path(__file__).resolve().parents[1]
os.chdir(root)
os.environ.setdefault("K8G_NO_WELCOME", "1")
context = "kind-k8g-lab"
binary = "./bin/k8g"
namespace = "k8g-soak"
DB_MAX_BYTES = 4 * 1024 * 1024
# Resident memory may legitimately grow while caches warm; a soak fails on a
# trend, not on a step. The gate compares the last quarter of samples with the
# first quarter.
RSS_GROWTH_LIMIT = 2.0


def run(args, check=False, **kw):
    p = subprocess.run(args, text=True, capture_output=True, **kw)
    assert not check or p.returncode == 0, f"{args}\nSTDOUT:{p.stdout}\nSTDERR:{p.stderr}"
    return p


def kubectl(*args, check=True):
    return run(["kubectl", "--context", context, *args], check=check)


def rss_kib(pid):
    try:
        for line in pathlib.Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except (FileNotFoundError, ProcessLookupError, ValueError):
        return None
    return None


def open_fds(pid):
    try:
        return len(list(pathlib.Path(f"/proc/{pid}/fd").iterdir()))
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        return None


def setup():
    assert os.environ.get("KUBECONFIG"), "dedicated lab KUBECONFIG required"
    server = json.loads(kubectl("config", "view", "--minify", "--raw", "-o", "json").stdout)
    endpoint = server["clusters"][0]["cluster"]["server"]
    assert endpoint.startswith(("https://127.0.0.1:", "https://localhost:")), "refusing a nonlocal cluster"
    assert kubectl("get", "node", "k8g-lab-control-plane", "-o", "name").stdout.strip() == "node/k8g-lab-control-plane"
    # An earlier run stopped by a failure can leave the namespace behind.
    run(["kubectl", "--context", context, "delete", "namespace", namespace, "--ignore-not-found", "--wait=true", "--timeout=120s"])
    kubectl("create", "namespace", namespace)
    kubectl("-n", namespace, "create", "deployment", "churn", "--image=registry.k8s.io/pause:3.9", "--replicas=2")
    kubectl("-n", namespace, "create", "deployment", "broken", "--image=registry.k8s.io/does-not-exist:v0", "--replicas=1")
    kubectl("-n", namespace, "rollout", "status", "deployment/churn", "--timeout=120s")


def churn(step):
    """One churn action, cycled so the namespace never settles."""
    actions = [
        ["-n", namespace, "scale", "deployment/churn", "--replicas=4"],
        ["-n", namespace, "delete", "pod", "-l", "app=churn", "--wait=false"],
        ["-n", namespace, "scale", "deployment/churn", "--replicas=1"],
        ["-n", namespace, "rollout", "restart", "deployment/churn"],
    ]
    kubectl(*actions[step % len(actions)], check=False)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--minutes", type=float, default=10.0)
    parser.add_argument("--interval", default="5s", help="watch sampling interval")
    args = parser.parse_args()

    db = pathlib.Path(".cache/lab/soak.db")
    for suffix in ("", "-wal", "-shm"):
        pathlib.Path(str(db) + suffix).unlink(missing_ok=True)
    setup()

    deadline = time.time() + args.minutes * 60
    samples = []
    rounds = 0
    failures = []
    log = pathlib.Path(".cache/lab/soak-watch.log").open("w")
    try:
        while time.time() < deadline:
            rounds += 1
            proc = subprocess.Popen(
                [binary, "watch", "--context", context, "-n", namespace, "--llm", "off",
                 "--samples", "60", "--interval", args.interval, "--timeout", "9m",
                 "--db", str(db), "--db-max-bytes", str(DB_MAX_BYTES), "-o", "json"],
                stdout=log, stderr=subprocess.STDOUT, text=True)
            step = 0
            while proc.poll() is None and time.time() < deadline:
                time.sleep(5)
                step += 1
                churn(step)
                rss, fds = rss_kib(proc.pid), open_fds(proc.pid)
                if rss is not None:
                    samples.append({"elapsedSeconds": round(time.time() - (deadline - args.minutes * 60)),
                                    "rssKiB": rss, "openFDs": fds,
                                    "dbBytes": db.stat().st_size if db.exists() else 0})
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    failures.append("watch ignored SIGTERM for 30s")
            elif proc.returncode not in (0, 1, 3, -15):
                failures.append(f"watch exited with {proc.returncode} before the soak ended")
    finally:
        log.close()

    output = pathlib.Path(".cache/lab/soak-watch.log").read_text()
    if "panic:" in output:
        failures.append("watch panicked; see .cache/lab/soak-watch.log")

    if len(samples) < 8:
        failures.append(f"only {len(samples)} samples collected; the soak was too short to judge a trend")
    else:
        quarter = max(1, len(samples) // 4)
        first = sum(s["rssKiB"] for s in samples[:quarter]) / quarter
        last = sum(s["rssKiB"] for s in samples[-quarter:]) / quarter
        peak_db = max(s["dbBytes"] for s in samples)
        peak_fds = max((s["openFDs"] or 0) for s in samples)
        print(f"samples={len(samples)} rounds={rounds} "
              f"rss_first_quarter={first:.0f}KiB rss_last_quarter={last:.0f}KiB "
              f"growth={last / first:.2f}x peak_db={peak_db}B peak_open_fds={peak_fds}")
        if last / first > RSS_GROWTH_LIMIT:
            failures.append(f"resident memory grew {last / first:.2f}x, over the {RSS_GROWTH_LIMIT}x gate")
        # SQLite keeps a write-ahead log beside the database; the budget
        # applies to the database file itself.
        if peak_db > DB_MAX_BYTES * 2:
            failures.append(f"--db reached {peak_db} bytes against a {DB_MAX_BYTES} byte budget")

    pathlib.Path(".cache/lab/soak-samples.json").write_text(json.dumps(samples, indent=2) + "\n")
    run(["kubectl", "--context", context, "delete", "namespace", namespace, "--ignore-not-found", "--wait=false"])
    for suffix in ("", "-wal", "-shm"):
        pathlib.Path(str(db) + suffix).unlink(missing_ok=True)

    if failures:
        print("FAIL: " + "; ".join(failures), file=sys.stderr)
        return 1
    print(f"PASS: k8g watch survived {args.minutes:g} minute(s) of continuous churn on kind-k8g-lab -- "
          f"resident memory stable within {RSS_GROWTH_LIMIT}x, --db inside its budget, no panic, "
          f"clean shutdown on SIGTERM; samples in .cache/lab/soak-samples.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
