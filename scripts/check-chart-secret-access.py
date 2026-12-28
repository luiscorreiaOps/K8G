#!/usr/bin/env python3
"""Fail when a rendered Pod mounts a Secret its non-root process cannot read.

The chart runs every container as a fixed non-root UID. A Secret file is
owned by root; a mode without the world-read bit is readable only through
the Pod's fsGroup, which the kubelet applies as the file's group with group
read. A Pod that mounts such a Secret without fsGroup starts and then fails
to read its own certificate, token or kubeconfig. Usage:
    check-chart-secret-access.py rendered.yaml...
"""
import sys

import yaml


def pod_specs(doc):
    spec = (doc or {}).get("spec") or {}
    template = (spec.get("jobTemplate") or {}).get("spec", spec).get("template") or {}
    if template.get("spec"):
        yield template["spec"]
    elif doc.get("kind") == "Pod":
        yield spec


def secret_modes(volume):
    if "secret" in volume:
        src = volume["secret"]
        yield src.get("defaultMode", 0o644)
        for item in src.get("items") or []:
            if "mode" in item:
                yield item["mode"]
    if "projected" in volume:
        src = volume["projected"]
        for s in src.get("sources") or []:
            if "secret" in s:
                yield src.get("defaultMode", 0o644)
                for item in s["secret"].get("items") or []:
                    if "mode" in item:
                        yield item["mode"]


def main(paths):
    problems = []
    for path in paths:
        with open(path) as f:
            for doc in yaml.safe_load_all(f):
                if not isinstance(doc, dict):
                    continue
                for spec in pod_specs(doc):
                    if (spec.get("securityContext") or {}).get("fsGroup") is not None:
                        continue
                    for volume in spec.get("volumes") or []:
                        for mode in secret_modes(volume):
                            if not mode & 0o004:
                                name = (doc.get("metadata") or {}).get("name")
                                problems.append(f"{path}: {doc.get('kind')}/{name} volume {volume['name']} mode {mode:o} without fsGroup")
    for p in problems:
        print(p, file=sys.stderr)
    if not paths:
        print("check-chart-secret-access: no rendered files given", file=sys.stderr)
        return 2
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
