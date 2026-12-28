#!/usr/bin/env python3
"""Run locally what CI runs, derived from the workflow itself.

The point is that this cannot drift from .github/workflows/ci.yaml: the
command list is read out of the workflow at run time, not transcribed here.
A step added to CI is a step this runs, without anyone remembering to
update a second list.

Groups:
  fast     the jobs that need no cluster: checks, race, go-next, security
  cluster  the end-to-end jobs, each of which builds a kind lab
  all      both, in CI's own order

What it deliberately does not do: it does not create or delete the kind
cluster between jobs the way CI does (each CI job gets a fresh runner), so
the cluster jobs run against the lab that is already there. It prints every
command before running it and stops at the first failure.
"""
import argparse
import hashlib
import os
import pathlib
import re
import shutil
import subprocess
import sys

try:
    import yaml
except ImportError:
    sys.exit("this needs PyYAML: pip install --user pyyaml (or run the steps by hand)")

ROOT = pathlib.Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/ci.yaml"
GOMOD = ROOT / "go.mod"

# Jobs by group. "docker" and "publish" build and push images; they are not
# part of a correctness gate and are left out on purpose, which is stated
# rather than hidden.
FAST = ["checks", "race", "go-next", "security"]
CLUSTER = ["e2e-core", "e2e-admission", "e2e-resilience"]
EXCLUDED = {"kubernetes-matrix": "needs its own kind node image per Kubernetes version",
            "docker": "builds a container image, not a correctness check",
            "publish": "release artifacts"}

# Lines that only mean something on a runner.
RUNNER_ONLY = re.compile(r"\$RUNNER_TEMP|::notice::|kind delete cluster|^\s*$")

# A runner-only block: "if command -v X ...; then", runner-only lines, "fi".
# It is skipped whole, and only when every line of its body is runner-only;
# otherwise dropping its condition would run the body unconditionally.
RUNNER_BLOCK_START = re.compile(r"^if command -v [A-Za-z0-9_-]+ >/dev/null; then$")


def validation_venv():
    """The venv CI's setup-e2e-tools action creates, made locally.

    Steps like `make contracts` and the e2e scripts import jsonschema, and
    CI reaches it through PATH as python3. Without the same venv the local
    run skips those checks with an import error, which is the subset
    problem this script exists to remove.
    """
    venv = ROOT / ".cache/validation-venv"
    python = venv / "bin/python"
    requirements = ROOT / "scripts/requirements-validation.txt"
    stamp = venv / "requirements.sha"
    want = hashlib.sha256(requirements.read_bytes()).hexdigest()
    # An interrupted run can leave the directory without pip, which then
    # fails every later run with "No module named pip": rebuild it instead.
    has_pip = python.exists() and subprocess.run(
        [str(python), "-m", "pip", "--version"], capture_output=True).returncode == 0
    if not has_pip:
        if venv.exists():
            shutil.rmtree(venv)
        print(f"creating the validation venv in {venv.relative_to(ROOT)} (CI's setup-e2e-tools equivalent)")
        created = subprocess.run([sys.executable, "-m", "venv", str(venv)])
        if created.returncode != 0 or subprocess.run(
                [str(python), "-m", "pip", "--version"], capture_output=True).returncode != 0:
            sys.exit("cannot create a working venv with pip; install python3-venv/ensurepip, "
                     "or run the steps with a venv of your own on PATH")
        stamp.unlink(missing_ok=True)
    if not stamp.exists() or stamp.read_text().strip() != want:
        subprocess.run([str(python), "-m", "pip", "install", "--quiet", "-r", str(requirements)], check=True)
        stamp.write_text(want + "\n")
    return str(venv / "bin")


def go_version_of(job):
    """The Go version this job installs, as the workflow declares it.

    The setup action installs the go.mod version unless the job passes
    go-version, and sets GOTOOLCHAIN=local when it does. Running a job on
    the wrong toolchain is not a faithful local run: `make proto-check`, for
    one, regenerates the protobuf code with whatever Go is on PATH, and the
    comment formatting differs between 1.26 and 1.27, so the wrong toolchain
    reports a diff that CI never sees.
    """
    for step in job.get("steps", []):
        uses = step.get("uses", "")
        if "setup-go-cached" in uses:
            pinned = (step.get("with") or {}).get("go-version", "")
            if pinned:
                return str(pinned)
    for line in GOMOD.read_text().splitlines():
        if line.startswith("go "):
            return line.split()[1]
    return ""


def toolchain(version):
    """Path to a local toolchain for version, or None to use PATH's go.

    A bare minor ("1.27") matches any patch of it that is installed.
    """
    if not version:
        return None
    current = subprocess.run(["go", "env", "GOVERSION"], capture_output=True, text=True).stdout.strip()
    current = current.removeprefix("go").split("-")[0]
    if current == version or current.startswith(version + "."):
        return None
    sdk = pathlib.Path.home() / "sdk"
    candidates = sorted(sdk.glob(f"go{version}*/bin/go")) if sdk.is_dir() else []
    if candidates:
        return str(candidates[-1])
    return f"MISSING:{version}"


# Lines that only make sense as part of a larger shell construct. Steps are
# run one line at a time, so a body would run without its condition.
SHELL_CONSTRUCT = re.compile(r"^(if|then|else|elif|fi|for|while|until|do|done|case|esac)\b|\\$|[{(]$")


def steps_of(job, name):
    """Every shell command the job runs, in order, minus runner-only lines.

    A step that needs a real shell (a condition, a loop, a continued line)
    is refused rather than run line by line, which would drop its logic.
    """
    out = []
    for step in job.get("steps", []):
        run = step.get("run")
        if not run:
            continue
        in_block = False
        for line in run.splitlines():
            line = line.strip()
            if in_block:
                if line == "fi":
                    in_block = False
                elif not RUNNER_ONLY.search(line):
                    sys.exit(f"job {name}, step {step.get('name', '?')!r}: {line!r} runs under a condition "
                             f"this script cannot evaluate; extend scripts/ci-local.py")
                continue
            if RUNNER_BLOCK_START.match(line):
                in_block = True
                continue
            if not line or line.startswith("#") or RUNNER_ONLY.search(line):
                continue
            if SHELL_CONSTRUCT.search(line):
                sys.exit(f"job {name}, step {step.get('name', '?')!r}: {line!r} is part of a shell "
                         f"construct this script cannot run line by line; extend scripts/ci-local.py")
            out.append(line)
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--group", choices=["fast", "cluster", "all"], default="fast")
    parser.add_argument("--list", action="store_true", help="print the commands and exit")
    parser.add_argument("--only", default="", help="comma-separated job names from the group, to re-run one after fixing it")
    args = parser.parse_args()

    workflow = yaml.safe_load(WORKFLOW.read_text())
    jobs = workflow["jobs"]
    wanted = FAST if args.group == "fast" else CLUSTER if args.group == "cluster" else FAST + CLUSTER
    missing = [name for name in wanted if name not in jobs]
    if missing:
        sys.exit(f"the workflow no longer has these jobs: {missing}; update scripts/ci-local.py")
    unknown = sorted(set(jobs) - set(FAST) - set(CLUSTER) - set(EXCLUDED))
    if unknown:
        sys.exit(f"the workflow has jobs this script does not classify: {unknown}; "
                 f"add them to FAST, CLUSTER or EXCLUDED so nothing is silently skipped")
    if args.only:
        # Narrowing is for re-running one job after fixing it. It never
        # widens the group, and an unknown name is an error rather than a
        # silent empty run.
        only = [name.strip() for name in args.only.split(",") if name.strip()]
        outside = [name for name in only if name not in wanted]
        if outside:
            sys.exit(f"--only names jobs outside group {args.group}: {outside}")
        wanted = [name for name in wanted if name in only]

    plan = [(name, steps_of(jobs[name], name), go_version_of(jobs[name])) for name in wanted]
    if args.list:
        for name, commands, version in plan:
            print(f"--- {name} (Go {version or 'from PATH'}) ---")
            for c in commands:
                print("   ", c)
        if args.group in ("cluster", "all"):
            print("\nnot run, and why:")
            for name, why in EXCLUDED.items():
                print(f"    {name}: {why}")
        return 0

    if args.group in ("cluster", "all") and not os.environ.get("KUBECONFIG"):
        sys.exit("the cluster jobs need KUBECONFIG pointing at the lab "
                 "(export KUBECONFIG=$PWD/.cache/lab/kubeconfig)")

    env = dict(os.environ)
    env.setdefault("K8G_NO_WELCOME", "1")
    env["PATH"] = os.pathsep.join([validation_venv(), str(ROOT / ".cache/tools"), env.get("PATH", "")])
    for name, commands, version in plan:
        go = toolchain(version)
        if isinstance(go, str) and go.startswith("MISSING:"):
            want = go.split(":", 1)[1]
            print(f"\n=== {name} ===", file=sys.stderr)
            print(f"this job runs on Go {want} and no such toolchain is installed. CI installs it, so a run "
                  f"on another version is not the same check:\n"
                  f"    go install golang.org/dl/go{want}@latest && go{want} download", file=sys.stderr)
            return 1
        jobenv = dict(env)
        if go:
            # Both: make uses $(GO), and the steps that call go directly
            # (go version, go run, govulncheck) resolve it from PATH.
            jobenv["GO"] = go
            jobenv["PATH"] = str(pathlib.Path(go).parent) + os.pathsep + jobenv["PATH"]
            jobenv["GOTOOLCHAIN"] = "local"
        print(f"\n=== {name} (Go {version or 'from PATH'}) ===", flush=True)
        for command in commands:
            print(f"$ {command}", flush=True)
            if subprocess.run(command, shell=True, cwd=ROOT, env=jobenv).returncode != 0:
                print(f"\nFAILED in job {name}: {command}", file=sys.stderr)
                return 1
    print(f"\nOK: every command of {', '.join(name for name, _, _ in plan)} passed.")
    if args.group == "fast":
        print("NOT RUN: " + ", ".join(CLUSTER) + " (use --group cluster with the kind lab up), "
              + ", ".join(f"{k} ({v})" for k, v in EXCLUDED.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
