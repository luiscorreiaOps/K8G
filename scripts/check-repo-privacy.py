#!/usr/bin/env python3
"""Reject personal home paths in repository text without printing path values."""
import pathlib
import re
import subprocess
import sys


HOME_PATHS = (
    re.compile(r"(?<![\w.-])/(?:home|Users)/([^/\s\"'<>]+)(?=/|$)"),
    re.compile(r"(?i)(?<![\w.-])[A-Z]:\\Users\\([^\\\s\"'<>]+)(?=\\|$)"),
)
GENERIC_USERS = {"example", "runner", "user", "shared"}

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

if failures:
    for path, line_number in failures:
        print(f"personal home path found: {path}:{line_number}", file=sys.stderr)
    raise SystemExit(1)

print("repository privacy check passed")
