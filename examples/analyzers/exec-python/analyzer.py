#!/usr/bin/env python3
"""Example exec analyzer (standard library only): flags Pods that run as
the namespace's "default" ServiceAccount, for teams whose internal rule is
one ServiceAccount per workload.

    k8g scan --external-analyzer-exec default-sa=/abs/path/analyzer.py
"""
import json
import sys

DESCRIPTION = {
    "protocolVersions": ["v1alpha1"],
    "name": "default-sa",
    "version": "0.1.0",
    "description": "Pods running as the default ServiceAccount",
    "kinds": [{"group": "", "version": "v1", "kind": "Pod"}],
    "maxFindings": 100,
}


def analyze(request):
    findings = []
    for obj in request.get("objects", []):
        status = obj.get("status", {})
        # An empty value means the bundle did not record the field; only an
        # explicit "default" is reported.
        if status.get("serviceAccountName") != "default":
            continue
        if status.get("phase") in ("Succeeded", "Failed"):
            continue
        findings.append({
            "ruleId": "pod-default-serviceaccount",
            "severity": "SEVERITY_INFO",
            "confidence": "CONFIDENCE_HIGH",
            "resource": obj["ref"],
            "explanation": "Pod runs as the namespace's default ServiceAccount, which every workload in the namespace shares.",
            "nextSteps": ["Create a dedicated ServiceAccount for this workload and set spec.serviceAccountName in its Pod template."],
        })
    return {"status": "STATUS_OK", "findings": findings}


def main():
    verb = sys.argv[1] if len(sys.argv) > 1 else ""
    request = json.load(sys.stdin)
    if verb == "describe":
        json.dump(DESCRIPTION, sys.stdout)
    elif verb == "analyze":
        json.dump(analyze(request), sys.stdout)
    else:
        print("usage: analyzer.py describe|analyze", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
