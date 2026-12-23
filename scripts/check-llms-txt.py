#!/usr/bin/env python3
"""Keep llms.txt in step with the repository: every document under docs/ is
listed, and every listed link names a tracked file on the main branch."""
import pathlib
import re
import subprocess
import sys

PREFIX = "https://raw.githubusercontent.com/luiscorreiaOps/K8G/main/"
LINK = re.compile(r"\]\(([^)\s]+)\)")


def main() -> int:
    tracked = set(
        subprocess.check_output(["git", "ls-files", "-z"]).decode().split("\0")
    )
    text = pathlib.Path("llms.txt").read_text(encoding="utf-8")
    failures = []
    listed = set()
    for line_number, line in enumerate(text.splitlines(), 1):
        for url in LINK.findall(line):
            if not url.startswith(PREFIX):
                failures.append(f"llms.txt:{line_number}: link is not a raw main-branch URL")
                continue
            path = url[len(PREFIX):]
            if path not in tracked:
                failures.append(f"llms.txt:{line_number}: {path} is not a tracked file")
            listed.add(path)
    for path in sorted(tracked):
        if path.startswith("docs/") and path.endswith((".md", ".json")) and path not in listed:
            failures.append(f"llms.txt: {path} is not listed")
    for failure in failures:
        print(failure, file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
