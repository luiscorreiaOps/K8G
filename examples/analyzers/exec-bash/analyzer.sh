#!/usr/bin/env bash
# Example exec analyzer: flags LoadBalancer Services that expose ports other
# than 80 and 443. Needs bash and jq.
#
#   k8g scan --external-analyzer-exec lb-ports=/abs/path/analyzer.sh
set -euo pipefail

case "${1:-}" in
describe)
  cat <<'JSON'
{"protocolVersions":["v1alpha1"],"name":"lb-ports","version":"0.1.0","description":"LoadBalancer Services exposing ports other than 80/443","kinds":[{"group":"","kind":"Service"}],"maxFindings":50}
JSON
  ;;
analyze)
  jq -c '{status: "STATUS_OK", findings: [
    .objects[]?
    | select(.status.serviceType == "LoadBalancer")
    | . as $o
    | [ $o.status.servicePorts[]? | .port | select(. != 80 and . != 443) ] as $extra
    | select($extra | length > 0)
    | {
        ruleId: "loadbalancer-unexpected-port",
        severity: "SEVERITY_WARNING",
        confidence: "CONFIDENCE_HIGH",
        resource: $o.ref,
        explanation: ("LoadBalancer Service exposes port(s) " + ($extra | map(tostring) | join(", ")) + " besides 80/443; the cloud load balancer may publish them outside the cluster."),
        nextSteps: ["Confirm these ports must be reachable from outside the cluster; otherwise serve them from a ClusterIP Service."]
      }
  ]}'
  ;;
*)
  echo "usage: $0 describe|analyze" >&2
  exit 2
  ;;
esac
