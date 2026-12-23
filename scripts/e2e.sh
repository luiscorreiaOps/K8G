#!/usr/bin/env bash
set -euo pipefail
: "${KUBECONFIG:?Set the dedicated lab kubeconfig}"
context=kind-k8g-lab
server=$(kubectl --context "$context" config view --minify -o jsonpath='{.clusters[0].cluster.server}')
case "$server" in https://127.0.0.1:*|https://localhost:*) ;; *) echo 'Refusing nonlocal endpoint' >&2; exit 1;; esac
[[ $(kubectl --context "$context" get node k8g-lab-control-plane -o name) == node/k8g-lab-control-plane ]]
mkdir -p .cache/lab
kubectl --context "$context" -n healthy rollout status deployment/healthy --timeout=120s
# Wait for real controller/container states; a successful scan alone is not enough.
attempts=${E2E_FAULT_ATTEMPTS:-60}
[[ "$attempts" =~ ^[1-9][0-9]*$ ]] && (( attempts <= 120 )) || {
  echo 'E2E_FAULT_ATTEMPTS must be an integer from 1 to 120' >&2
  exit 1
}
faults_ready=false
for attempt in $(seq 1 "$attempts"); do
  bundle_dir=$(mktemp -d .cache/lab/fault-capture-XXXXXX)
  bundle="$bundle_dir/bundle.json"
  ./bin/k8g scan --context "$context" -n demo --page-size 2 --llm off --export "$bundle" -o json > .cache/lab/faults.json
  if python3 - <<'PYFAULT'
import json,sys
r=json.load(open('.cache/lab/faults.json'))
expected={'pod.crash-loop','pod.image-pull','pod.pending','workload.unavailable','service.no-endpoints','pod.oom-killed'}
actual={f['analyzer'] for f in r['findings']}
missing=sorted(expected-actual)
checkout_crash_loop=any(
    f['analyzer']=='pod.crash-loop' and f['resource']['name'].startswith('checkout-')
    for f in r['findings']
)
if missing or not checkout_crash_loop or r['status']!='complete':
    print(
        f"Waiting for fault fixtures: missing={missing}, checkout_crash_loop={checkout_crash_loop}, "
        f"status={r['status']}, observed={sorted(actual)}", file=sys.stderr
    )
    sys.exit(1)
PYFAULT
  then
    faults_ready=true
    break
  fi
  if (( attempt < attempts )); then sleep 5; fi
done
if [[ "$faults_ready" != true ]]; then
  echo "FAIL: fault fixtures did not produce all required findings after $attempts captures" >&2
  {
    kubectl --context "$context" -n demo get pods,deployments,services,endpointslices -o wide
    kubectl --context "$context" -n demo describe pods
    kubectl --context "$context" -n demo get events --sort-by=.metadata.creationTimestamp
  } > .cache/lab/fixture-status.txt 2>&1 || true
  cat .cache/lab/fixture-status.txt >&2
  exit 1
fi
./bin/k8g scan --context "$context" -n healthy --llm off -o json > .cache/lab/healthy.json
./bin/k8g doctor --context "$context" -n demo -o json > .cache/lab/doctor.json
./bin/k8g diagnose deployment/checkout --context "$context" -n demo -o json > .cache/lab/diagnosis.json
./bin/k8g topology --context "$context" -n demo -o json > .cache/lab/topology.json
cp .cache/lab/faults.json .cache/lab/live.json
./bin/k8g replay --file "$bundle" -o json > .cache/lab/replay.json
./bin/k8g incidents --file "$bundle" -o json > .cache/lab/incidents.json
./bin/k8g investigate deployment/checkout --file "$bundle" --max-steps 2 -o json > .cache/lab/runbook-replay.json
./bin/k8g investigate pod/image-pull --context "$context" -n demo --max-steps 2 -o json > .cache/lab/runbook-live.json
./bin/k8g investigate pod/image-pull --context "$context" -n demo --refresh-target -o json > .cache/lab/target-refresh.json
./bin/k8g compare --before "$bundle" --after "$bundle" -o json > .cache/lab/comparison-identical.json
./bin/k8g watch --context "$context" -n healthy --samples 2 --interval 1s --timeout 30s -o json > .cache/lab/watch-healthy.jsonl
store_parent=$(mktemp -d .cache/lab/store-run-XXXXXX)
./bin/k8g watch --context "$context" -n healthy --samples 2 --interval 1s --store-dir "$store_parent/bundles" -o json > .cache/lab/watch-stored.jsonl
./bin/k8g incidents --context "$context" -n healthy -o json > .cache/lab/healthy-incidents.json
plan_dir=$(mktemp -d .cache/lab/plan-run-XXXXXX)
before_replicas=$(kubectl --context "$context" -n healthy get deployment healthy -o jsonpath='{.spec.replicas}')
./bin/k8g plan scale deployment/healthy --context "$context" -n healthy --replicas 2 --export "$plan_dir/draft.json" -o json > .cache/lab/plan-generated.json
./bin/k8g plan validate --file "$plan_dir/draft.json" -o json > .cache/lab/plan-validated.json
after_replicas=$(kubectl --context "$context" -n healthy get deployment healthy -o jsonpath='{.spec.replicas}')
[[ "$before_replicas" == 1 && "$after_replicas" == 1 ]]
python3 - <<'PY'
import json
from pathlib import Path
load=lambda name: json.loads(Path('.cache/lab/'+name+'.json').read_text())
faults=load('faults');healthy=load('healthy')
draft=load('plan-generated')
assert draft==load('plan-validated')
assert draft['beforeReplicas']==1 and draft['afterReplicas']==2
assert draft['execution']=='not-authorized' and draft['dryRun']=='not-performed'
assert [op['op'] for op in draft['patch']]==['test','test','test','replace']
assert draft['patch'][0]['value']==draft['target']['uid']
expected={'pod.crash-loop','pod.image-pull','pod.pending','workload.unavailable','service.no-endpoints','pod.oom-killed'}
assert expected<={f['analyzer'] for f in faults['findings']}, sorted(expected-{f['analyzer'] for f in faults['findings']})
assert faults['status']=='complete' and healthy['status']=='complete'
assert healthy['findings']==[],healthy['findings']
assert load('live')==load('replay'),'offline replay mismatch'
inc=load('incidents')
assert {f['id'] for f in inc['findings']}=={ref for i in inc['incidents'] for ref in i['findingRefs']}
assert all(set(i['evidenceRefs'])<={e['id'] for e in inc['evidence']} for i in inc['incidents'])
assert any(i['resource']['kind']=='Deployment' and i['resource']['name']=='checkout' and len(i['findingRefs'])>=2 for i in inc['incidents'])
assert not load('healthy-incidents').get('incidents')
refresh=load('target-refresh');probe=refresh['investigation']['probe']
assert probe['readOnly'] and probe['status'] in ('unchanged','changed')
assert probe['evidence']['observation']['ref']['uid']==probe['resource']['uid']
assert probe['baselineEvidenceRef'] in {e['id'] for e in refresh['evidence']}
comparison=load('comparison-identical')
assert comparison['changes'] and all(c['state']=='observed-in-both' for c in comparison['changes'])
assert all(set(o['evidenceID'] for o in i.get('timeline',[]))==set(i['evidenceRefs']) for i in inc['incidents'])
samples=[json.loads(line) for line in Path('.cache/lab/watch-healthy.jsonl').read_text().splitlines()]
assert len(samples)==2 and [s['sequence'] for s in samples]==[1,2]
assert all(s['report']['status']=='complete' and not s['report']['findings'] for s in samples)
assert samples[1]['comparison']['changes']==[] and 'comparison' not in samples[0]
stored=[json.loads(line) for line in Path('.cache/lab/watch-stored.jsonl').read_text().splitlines()]
assert len(stored)==2 and len({s['savedBundle'] for s in stored})==2
import subprocess,stat
for sample in stored:
    path=Path(sample['savedBundle'])
    assert stat.S_IMODE(path.stat().st_mode)==0o600 and stat.S_IMODE(path.parent.stat().st_mode)==0o700
    replay=json.loads(subprocess.check_output(['./bin/k8g','replay','--file',str(path),'-o','json']))
    assert replay['findings']==sample['report']['findings'] and replay['evidence']==sample['report']['evidence']
for name in ('runbook-replay','runbook-live'):
    report=load(name); investigation=report['investigation']
    assert investigation['runbookVersion']=='1' and investigation['maxSteps']==2
    assert investigation['stopReason']=='runbook-complete' and len(investigation['steps'])==2
    assert len({s['id'] for s in investigation['steps']})==2
    assert all(s['readOnly'] and set(s['evidenceRefs'])<={e['id'] for e in report['evidence']} for s in investigation['steps'])
    assert report['model']=={'mode':'off','calls':0}
live_hypotheses=load('runbook-live')['investigation']['hypotheses']
# A freshly applied lab workload may add one bounded recent-change hypothesis.
recent=[h for h in live_hypotheses if h['category']=='recent-change']
assert len(recent)<=1 and all(h['state']!='probable-cause' for h in recent)
assert len(live_hypotheses)-len(recent)==4
inspected={ref for step in load('runbook-live')['investigation']['steps'] for ref in step['evidenceRefs']}
assert all(set(h['evidenceRefs']+h['excludedEvidenceRefs'])<=inspected for h in live_hypotheses)
assert any(e['relation']=='owns' for e in load('topology')['topology']['edges'])
assert all(f['resource']['kind'] in ('Deployment','ReplicaSet','Pod') for f in load('diagnosis')['findings'])
assert all(x['model']=={'mode':'off','calls':0} for x in (faults,healthy,load('replay')))
print('PASS: real faults, healthy control, doctor, diagnosis, graph, pagination and offline replay')
PY
