#!/usr/bin/env bash
set -euo pipefail
: "${KUBECONFIG:?Set KUBECONFIG to the dedicated kind lab kubeconfig}"
context=kind-k8g-lab
server=$(kubectl --kubeconfig "$KUBECONFIG" --context "$context" config view --minify -o jsonpath='{.clusters[0].cluster.server}')
case "$server" in https://127.0.0.1:*|https://localhost:*) ;; *) echo 'Refusing a non-loopback lab endpoint' >&2; exit 1;; esac
node=$(kubectl --context "$context" get node k8g-lab-control-plane -o jsonpath='{.metadata.labels.kubernetes\.io/hostname}')
[[ "$node" == k8g-lab-control-plane ]] || { echo 'Not the dedicated lab node' >&2; exit 1; }
kubectl --context "$context" apply -f examples/lab/
