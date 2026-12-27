#!/usr/bin/env python3
"""End-to-end test of the interactive console against a real terminal.

The console is the only surface with no end-to-end coverage: its unit tests
drive the engine, not a terminal. This script allocates a real pty, runs
`k8g console` inside it against kind-k8g-lab, presses keys the way a person
would, and asserts what the screen shows -- including that the alternate
screen and the cursor are restored on exit, which no unit test can observe.

Read-only throughout: the console has no write path to the cluster, and this
script only navigates it.
"""
import json
import os
import pathlib
import pty
import re
import select
import signal
import shutil
import subprocess
import sys
import tempfile
import time

root = pathlib.Path(__file__).resolve().parents[1]
os.chdir(root)
context = "kind-k8g-lab"
namespace = "demo"
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][AB0]|\x1b[=>]|\x1b\][^\x07]*\x07")


class Console:
    """A k8g console running in a real pty."""

    def __init__(self, args, env=None, columns=140, rows=45):
        self.master, slave = pty.openpty()
        import fcntl
        import struct
        import termios
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))
        environment = dict(os.environ)
        # The console keeps its settings and its audit log of the commands
        # run from it under the user's config directory; a test must not
        # write into the real one of whoever runs it.
        environment.update({"TERM": "xterm-256color", "K8G_NO_WELCOME": "1", "NO_COLOR": "1",
                            "COLUMNS": str(columns), "LINES": str(rows), "XDG_CONFIG_HOME": config_home})
        environment.update(env or {})
        self.proc = subprocess.Popen(args, stdin=slave, stdout=slave, stderr=slave,
                                     env=environment, close_fds=True)
        os.close(slave)
        self.buffer = ""
        self.raw = ""

    def read(self, timeout=0.3):
        deadline = time.time() + timeout
        while time.time() < deadline:
            ready, _, _ = select.select([self.master], [], [], max(0.0, deadline - time.time()))
            if not ready:
                break
            try:
                chunk = os.read(self.master, 65536)
            except OSError:
                break
            if not chunk:
                break
            text = chunk.decode("utf-8", "replace")
            self.raw += text
            self.buffer += ANSI.sub("", text)
        return self.buffer

    def expect(self, needle, timeout=60, label=""):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if needle in self.read(0.3):
                return True
            if self.proc.poll() is not None:
                break
        raise AssertionError(
            f"{label or needle!r} never appeared within {timeout}s; "
            f"last screen:\n{self.buffer[-1500:]}")

    def send(self, keys):
        os.write(self.master, keys.encode())
        time.sleep(0.4)

    def clear(self):
        self.read(0.2)
        self.buffer = ""

    def close(self, expect_code=None, timeout=20):
        forced = False
        if self.proc.poll() is None:
            try:
                self.proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                forced = True
                self.proc.send_signal(signal.SIGINT)
                try:
                    self.proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=10)
        self.read(0.5)
        os.close(self.master)
        if expect_code is not None:
            assert not forced, f"the console did not exit on its own within {timeout}s\n{self.buffer[-1200:]}"
            assert self.proc.returncode == expect_code, (
                f"console exited {self.proc.returncode}, expected {expect_code}\n{self.buffer[-1200:]}")
        return self.proc.returncode


config_home = tempfile.mkdtemp(prefix="console-e2e-")


def check_lab():
    assert os.environ.get("KUBECONFIG"), "dedicated lab KUBECONFIG required"
    raw = subprocess.run(["kubectl", "--context", context, "config", "view", "--minify", "--raw", "-o", "json"],
                         text=True, capture_output=True).stdout
    server = json.loads(raw)["clusters"][0]["cluster"]["server"]
    assert server.startswith(("https://127.0.0.1:", "https://localhost:")), "refusing a nonlocal cluster"


def wait_for_lab_faults(limit=300):
    """Wait until the lab's crash-loop fixture is in a crash loop.

    The findings screen is asserted to list crash-loop, which K8G reports
    once a container waits in CrashLoopBackOff (or has restarted several
    times). Right after 'make lab-apply' every Pod is still Pending, and the
    console collects once when it starts, so without this wait the script
    passes or fails depending on what ran before it.
    """
    start = time.time()
    end = start + limit
    while time.time() < end:
        raw = subprocess.run(["kubectl", "--context", context, "-n", namespace, "get", "pods", "-o", "json"],
                             text=True, capture_output=True).stdout
        try:
            pods = json.loads(raw).get("items", [])
        except ValueError:
            pods = []
        for pod in pods:
            if pod.get("status", {}).get("phase") in ("Succeeded", "Failed"):
                continue
            for status in pod.get("status", {}).get("containerStatuses") or []:
                state = status.get("state") or {}
                waiting = (state.get("waiting") or {}).get("reason", "")
                terminated = (state.get("terminated") or {}).get("reason", "")
                # The same two states the crash-loop rule reads: the kubelet
                # reports CrashLoopBackOff only for part of each back-off and
                # the last termination for the rest. Three restarts put the
                # back-off at 40s or more, so the state still holds when the
                # console collects a moment later.
                if status.get("restartCount", 0) >= 3 and (
                        waiting == "CrashLoopBackOff" or (not waiting and terminated)):
                    return time.time() - start
        time.sleep(3)
    raise AssertionError(f"no container in namespace {namespace} reached a crash loop within {limit}s: are the lab fixtures applied?")


def main():
    check_lab()
    waited = wait_for_lab_faults()
    started = time.time()
    checks = []

    # 1. The full-screen console against the real cluster.
    c = Console(["./bin/k8g", "console", "--context", context, "-n", namespace, "--llm", "off",
                 "--sre-file", "testdata/sre-console.yaml"])
    try:
        c.expect("READ-ONLY", timeout=90, label="the read-only badge")
        checks.append("intro and read-only badge")
        c.expect("Overview", timeout=90, label="the overview screen")
        checks.append("overview rendered from a real collection")

        # Alternate screen: a full-screen TUI must have switched to it.
        assert "\x1b[?1049h" in c.raw, "the console never entered the alternate screen"
        checks.append("alternate screen entered")

        for key, marker in (("f", "Findings"), ("i", "Incidents"), ("m", "Map"), ("c", "Coverage"), ("h", "Help")):
            c.clear()
            c.send(key)
            c.expect(marker, timeout=30, label=f"screen {marker} after pressing {key}")
            checks.append(f"key {key} opened {marker}")

        # The SRE screen loads the --sre-file on the workstation and must
        # show the declaration itself, not just an empty frame.
        c.clear()
        c.send("s")
        c.expect("demo-availability", timeout=60, label="the SLO from --sre-file on the SRE screen")
        checks.append("SRE screen loaded the declared SLO")

        # The lab's own fault fixtures must show up as findings.
        c.clear()
        c.send("f")
        c.expect("crash-loop", timeout=30, label="a real finding rule on the findings screen")
        checks.append("real lab findings listed")

        # Search filters the list on screen.
        c.clear()
        c.send("/checkout\r")
        c.expect("checkout", timeout=30, label="search results")
        checks.append("search filtered the list")

        # A k8g command runs inside the console.
        c.clear()
        c.send(":version\r")
        c.expect("K8G", timeout=30, label="the :version page")
        checks.append(":version ran as a console command")

        # Quitting asks first, then leaves.
        c.clear()
        c.send("q")
        c.expect("QUIT", timeout=20, label="the quit question")
        checks.append("q asked before quitting")
        c.send("y")
        code = c.close(expect_code=0)
        assert "\x1b[?1049l" in c.raw, "the console never left the alternate screen"
        assert "\x1b[?25h" in c.raw, "the console never restored the cursor"
        checks.append("clean exit with the terminal restored")

        # A command run from the console is audited, and in the isolated
        # config directory, never in the real one.
        audit = pathlib.Path(config_home, "k8g", "console-audit.log")
        assert audit.is_file(), f"the :version command left no audit entry in {audit}"
        entries = [json.loads(line) for line in audit.read_text().splitlines() if line.strip()]
        assert any(e.get("command", "").startswith("k8g version") and e.get("via") == "console" for e in entries), (
            f"no audited k8g version run in {entries}")
        checks.append(":version audited in the isolated config directory")
    finally:
        if c.proc.poll() is None:
            c.proc.kill()

    # 2. --plain must work on a terminal with no full screen at all.
    plain = Console(["./bin/k8g", "console", "--plain", "--context", context, "-n", namespace, "--llm", "off"],
                    env={"TERM": "dumb"})
    try:
        plain.expect("Overview", timeout=90, label="the plain overview")
        assert "\x1b[?1049h" not in plain.raw, "--plain must never enter the alternate screen"
        checks.append("--plain rendered without the alternate screen")
        # Plain mode reads whole lines and quits on "q" without asking.
        # A short wait: a plain console that ignores "q" must fail here,
        # not end up killed by the timeout fallback in close().
        plain.send("q\r")
        plain.close(expect_code=0, timeout=10)
        checks.append("--plain quit on q")
    finally:
        if plain.proc.poll() is None:
            plain.proc.kill()

    print(f"PASS: the interactive console drove a real pty against kind-k8g-lab -- {len(checks)} checks: "
          + "; ".join(checks)
          + f" ({waited:.0f}s waiting for the lab's crash loop, {time.time() - started:.0f}s in the console)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        shutil.rmtree(config_home, ignore_errors=True)
