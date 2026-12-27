#!/usr/bin/env bash
# Local validation against the kind lab. Never pushes, publishes, changes
# global credentials or targets another cluster.
set -euo pipefail
cd "$(dirname "$0")/.."
export KUBECONFIG="$PWD/.cache/lab/kubeconfig"
export GOMODCACHE=/tmp/k8g-gomod
export GOCACHE=/tmp/k8g-gocache
export PATH="$PWD/.cache/tools:$PATH"
mode=${1:-finish}

# kind_load loads a local image into every node of a kind cluster. With
# Docker's containerd image store, some kind releases fail with "failed to
# detect containerd snapshotter"; the fallback streams the image into each
# node's containerd directly.
kind_load() {
  local image=$1 cluster=$2 node
  kind load docker-image "$image" --name "$cluster" && return 0
  echo "kind load failed; importing $image into each node with ctr" >&2
  for node in $(kind get nodes --name "$cluster"); do
    docker save "$image" | docker exec -i "$node" ctr --namespace=k8s.io images import --all-platforms - >/dev/null
  done
}
case "$mode" in
  regression)
    scripts/local-validation.sh check
    scripts/e2e.sh
    # model-integration-e2e.py needs a running model; start a temporary one
    # (`finish` starts the persistent k8g-model service instead).
    mkdir -p .cache/benchmarks
    .cache/llama/llama-b13046/llama-server -m .cache/models/Qwen3-4B-Q4_K_M.gguf \
      -ngl 99 -c 4096 -t 8 --parallel 1 --host 127.0.0.1 --port 8088 \
      --no-webui-mcp-proxy --no-agent --jinja \
      > .cache/benchmarks/qwen3-4b-regression.log 2>&1 &
    model_pid=$!
    trap 'kill "$model_pid" 2>/dev/null || true; wait "$model_pid" 2>/dev/null || true' EXIT
    python3 - <<'PY'
import time,urllib.request
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
for _ in range(120):
 try:
  with opener.open('http://127.0.0.1:8088/health',timeout=1) as r:
   if r.status==200: break
 except Exception: pass
 time.sleep(0.5)
else: raise SystemExit('model service did not become healthy')
PY
    python3 scripts/model-integration-e2e.py
    kill "$model_pid" 2>/dev/null || true
    wait "$model_pid" 2>/dev/null || true
    trap - EXIT
    python3 scripts/guardian-audit-log-e2e.py
    python3 scripts/rbac-pagination-e2e.py
    python3 scripts/remediation-e2e.py
    python3 scripts/local-api-e2e.py
    python3 scripts/gitops-flux-gitea-e2e.py
    python3 scripts/operator-e2e.py
    python3 scripts/mcp-e2e.py
    python3 scripts/agui-e2e.py
    python3 scripts/oidc-e2e.py
    python3 scripts/webhook-adapters-e2e.py
    python3 scripts/otlp-receive-chart-e2e.py
    python3 scripts/guardian-ebpf-e2e.py
    python3 scripts/pyroscope-e2e.py
    # Installs Envoy Gateway from docker.io; heavier than the CI suites, so it
    # runs here and not in CI.
    python3 scripts/gateway-api-e2e.py
    python3 scripts/scheduling-simulation-e2e.py
    python3 scripts/console-e2e.py
    python3 scripts/chaos-replay.py
    # The soak needs minutes, not seconds: run the short form here and a
    # longer one by hand when judging a memory trend.
    python3 scripts/soak-watch.py --minutes 3
    make image
    kind_load k8g:dev k8g-lab
    job="k8g-regression-$(date +%s)"
    kubectl --context kind-k8g-lab -n demo create job "$job" --from=cronjob/k8g-k8g
    for _ in $(seq 1 60); do
      active=$(kubectl --context kind-k8g-lab -n demo get job "$job" -o jsonpath='{.status.active}')
      [[ -z "$active" ]] && break
      sleep 2
    done
    regression_pod=$(kubectl --context kind-k8g-lab -n demo get pods -l job-name="$job" -o jsonpath='{.items[0].metadata.name}')
    regression_exit=$(kubectl --context kind-k8g-lab -n demo get pod "$regression_pod" -o jsonpath='{.status.containerStatuses[0].state.terminated.exitCode}')
    case "$regression_exit" in
      # 0: status complete. 3: status partial, expected because the chart's
      # default ServiceAccount has no cluster-scoped read RBAC.
      0|3) ;;
      *) echo "k8g regression Job's scan container exited $regression_exit (expected 0 or 3)" >&2; exit 1;;
    esac
    kubectl --context kind-k8g-lab -n demo logs "job/$job" | grep -v '^Error: collection is partial$' > .cache/lab/resilience-helm-report.json
    .cache/validation-venv/bin/python scripts/validate-contracts.py
    exit 0;;
  resilience)
    mkdir -p .cache/resilience
    test_status=0
    go test -race -count=1 -timeout=90s -json ./tests/resilience > .cache/resilience/results.jsonl || test_status=$?
    python3 scripts/summarize-resilience.py .cache/resilience/results.jsonl tests/resilience/results.json
    exit "$test_status";;
  incidents)
    python3 -m unittest discover -s scripts -p "test_evaluate_incidents.py"
    python3 scripts/evaluate-incidents.py
    exit 0;;
  check)
    make check race helm-check sbom
    .cache/validation-venv/bin/python scripts/validate-contracts.py
    go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...
    go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12 .github/workflows/ci.yaml
    exit 0;;
  status)
    kubectl --context kind-k8g-lab get pods,jobs,cronjobs -n demo
    systemctl --user --no-pager status k8g-model || true
    exit 0;;
  finish) ;;
  *) echo 'Allowed modes: check, status, finish, incidents, resilience, regression' >&2; exit 2;;
esac
# Stop only the model service created by this project; never kill unrelated servers.
if systemctl --user is-active --quiet k8g-model; then
  [[ $(systemctl --user show k8g-model --property=WorkingDirectory --value) == "$PWD" ]] || { echo 'Refusing to stop a model service from another project' >&2; exit 1; }
  systemctl --user stop k8g-model
fi
python3 - <<'PY'
import hashlib,pathlib,subprocess
p=pathlib.Path('.cache/models/Qwen3-14B-Q4_K_M.gguf')
if not p.exists() or p.stat().st_size!=9001752960: raise SystemExit('14B download incomplete; finish has not started')
assert hashlib.file_digest(p.open('rb'),'sha256').hexdigest()=='500a8806e85ee9c83f3ae08420295592451379b4f8cf2d0f41c15dffeb6b81f0'
rows=subprocess.check_output(['ps','-eo','pid,comm,args'],text=True)
conflicts=[r for r in rows.splitlines() if any(x in r.split()[1:2] for x in ('llama-server','llama-bench','ollama'))]
assert not conflicts, 'Stop other model processes before 14B: '+str(conflicts)
pathlib.Path('.cache/benchmarks/14b-isolation.txt').write_text('Verified: no llama-server, llama-bench or ollama processes before 14B; official SHA-256 matched.\n')
print('14B integrity and exclusive model execution verified',flush=True)
PY
.cache/llama/llama-b13046/llama-bench -m .cache/models/Qwen3-14B-Q4_K_M.gguf \
  -p 512 -n 128 -r 3 -t 8 -ngl 99 -o json \
  > .cache/benchmarks/qwen3-14b-bench.json 2> .cache/benchmarks/qwen3-14b-bench.log
python3 scripts/benchmark-model.py --model .cache/models/Qwen3-14B-Q4_K_M.gguf \
  --label Qwen3-14B-Q4_K_M --output .cache/benchmarks/qwen3-14b-http.json
make image
server=$(kubectl --context kind-k8g-lab config view --minify -o jsonpath='{.clusters[0].cluster.server}')
case "$server" in https://127.0.0.1:*|https://localhost:*) ;; *) echo 'Refusing nonlocal cluster' >&2; exit 1;; esac
[[ $(kubectl --context kind-k8g-lab get node k8g-lab-control-plane -o name) == node/k8g-lab-control-plane ]]
kind_load k8g:dev k8g-lab
helm upgrade --install k8g charts/k8g --kube-context kind-k8g-lab -n demo \
  --set schedule='*/5 * * * *' --wait --timeout 120s
job="k8g-smoke-$(date +%s)"
kubectl --context kind-k8g-lab -n demo create job "$job" --from=cronjob/k8g-k8g
for _ in $(seq 1 60); do
  active=$(kubectl --context kind-k8g-lab -n demo get job "$job" -o jsonpath='{.status.active}')
  [[ -z "$active" ]] && break
  sleep 2
done
smoke_pod=$(kubectl --context kind-k8g-lab -n demo get pods -l job-name="$job" -o jsonpath='{.items[0].metadata.name}')
smoke_exit=$(kubectl --context kind-k8g-lab -n demo get pod "$smoke_pod" -o jsonpath='{.status.containerStatuses[0].state.terminated.exitCode}')
case "$smoke_exit" in
  # 0: status complete. 3: status partial, expected because the chart's
  # default ServiceAccount has no cluster-scoped read RBAC.
  0|3) ;;
  *) echo "k8g smoke Job's scan container exited $smoke_exit (expected 0 or 3)" >&2; exit 1;;
esac
kubectl --context kind-k8g-lab -n demo logs "job/$job" | grep -v '^Error: collection is partial$' > .cache/lab/helm-final-report.json
scripts/e2e.sh
# Start one persistent, task-owned loopback model service. No built-in model tools.
systemd-run --user --unit=k8g-model --collect --property=Restart=on-failure \
  --property="WorkingDirectory=$PWD" \
  "$PWD/.cache/llama/llama-b13046/llama-server" \
  -m "$PWD/.cache/models/Qwen3-4B-Q4_K_M.gguf" -ngl 99 -c 4096 -t 8 \
  --parallel 1 --host 127.0.0.1 --port 8088 --no-webui-mcp-proxy --no-agent --jinja
python3 - <<'PY'
import time,urllib.request
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
for _ in range(120):
 try:
  with opener.open('http://127.0.0.1:8088/health',timeout=1) as r:
   if r.status==200: break
 except Exception: pass
 time.sleep(0.5)
else: raise SystemExit('model service did not become healthy')
PY
python3 scripts/model-integration-e2e.py
.cache/validation-venv/bin/python scripts/validate-contracts.py
python3 - <<'PY'
import json,pathlib
from statistics import mean
rows=[]
for name in ('qwen3-1.7b','qwen3-4b','qwen3-14b'):
 r=json.loads(pathlib.Path(f'.cache/benchmarks/{name}-http.json').read_text())
 b=json.loads(pathlib.Path(f'.cache/benchmarks/{name}-bench.json').read_text())
 gpu=next(x['avg_ts'] for x in b if x['n_gpu_layers']!=0 and x['n_gen'])
 rows.append(f"| {r['model']} | {gpu:.2f} | {r['generation_tokens_per_second_mean']:.2f} | {r['correct']}/{r['cases']} | {r['load_seconds']:.2f}s |")
text='\n### Final sequential GPU model measurements\n\n| Model | B390 generation t/s | B390 HTTP generation t/s | A/B correct | Load to HTTP ready |\n|---|---:|---:|---:|---:|\n'+'\n'.join(rows)+'\n\n14B ran only after verifying no other inference processes. Its server was terminated before the preferred 4B service was started. Raw artifacts remain in `.cache/benchmarks/`. The local 4B service is `k8g-model.service`, bound to `127.0.0.1:8088`, with no built-in tools enabled. Stop with `systemctl --user stop k8g-model`. The Helm release now runs a CronJob every five minutes; an immediate Job from that CronJob completed. K8G real-model and outage fallback integration tests passed.\n'
print(text)
PY
