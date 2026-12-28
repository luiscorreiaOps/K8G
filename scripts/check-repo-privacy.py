#!/usr/bin/env python3
"""Reject personal home paths and whole secret-shaped tokens in repository
text, without printing the values found."""
import pathlib
import re
import subprocess
import sys


HOME_PATHS = (
    re.compile(r"(?<![\w.-])/(?:home|Users)/([^/\s\"'<>]+)(?=/|$)"),
    re.compile(r"(?i)(?<![\w.-])[A-Z]:\\Users\\([^\\\s\"'<>]+)(?=\\|$)"),
)
GENERIC_USERS = {"example", "runner", "user", "shared"}
# Whole tokens in the shapes secret scanners report. Test data builds them
# from two literals ("AKIA" + "...") so the source never holds one whole,
# even a documentation example, and no scanner alert is raised by it.
SECRET_SHAPES = re.compile(
    r"(?:AKIA|ASIA)[A-Z0-9]{16}|[sr]k_live_[A-Za-z0-9]{8,}"
    r"|xox[baprs]-[0-9A-Za-z-]{10,}|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{10,}|glpat-[A-Za-z0-9_-]{10,}"
    r"|AIza[0-9A-Za-z_-]{35}|-----BEGIN [A-Z ]*PRIVATE KEY-----"
)

paths = subprocess.check_output(
    ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"]
).split(b"\0")
markdown = (
    path
    for path in pathlib.Path(".").rglob("*.md")
    if not {".git", ".cache", "bin", "vendor"}.intersection(path.parts)
)
paths = set(filter(None, paths)) | {str(path).encode() for path in markdown}
failures = []
secrets = []
for raw_path in paths:
    path = pathlib.Path(raw_path.decode("utf-8", "replace"))
    try:
        content = path.read_bytes()
        if b"\0" in content:
            continue
        text = content.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        continue
    for line_number, line in enumerate(text.splitlines(), 1):
        for pattern in HOME_PATHS:
            for match in pattern.finditer(line):
                username = match.group(1)
                if username.casefold() not in GENERIC_USERS:
                    failures.append((str(path), line_number))
        if SECRET_SHAPES.search(line):
            secrets.append((str(path), line_number))

for path, line_number in failures:
    print(f"personal home path found: {path}:{line_number}", file=sys.stderr)
for path, line_number in secrets:
    print(
        f"whole secret-shaped token found: {path}:{line_number}"
        ' (split it in two literals, e.g. "AKIA" + "...")',
        file=sys.stderr,
    )
if failures or secrets:
    raise SystemExit(1)

print("repository privacy check passed")
