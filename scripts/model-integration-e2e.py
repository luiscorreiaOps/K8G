#!/usr/bin/env python3
"""Run K8G against an already running local model, then verify the saved report."""
import json, os, pathlib, subprocess

import os
# Suppress the first-run welcome message and its state file.
os.environ.setdefault("K8G_NO_WELCOME", "1")
assert os.environ.get('KUBECONFIG'),'Use dedicated lab KUBECONFIG'
base=['./bin/k8g','investigate','pod/image-pull','--context','kind-k8g-lab','-n','demo','--llm','choice','--model','local','--model-endpoint','http://127.0.0.1:8088','-o','json']
p=subprocess.run(base,capture_output=True,text=True,check=True)
r=json.loads(p.stdout)
assert r['model']=={'mode':'choice','calls':1},r['model']
i=r['investigation']
assert i['decisionSource']=='local-model-advisory',i
assert len(i['steps'])==1 and i['steps'][0]['readOnly'] is True
assert i['selection'] in ('A','B') and r['remediation']=='not_executed'
pathlib.Path('.cache/lab/model-investigation.json').write_text(json.dumps(r,indent=2)+'\n')
# A closed local port simulates a model outage.
base[base.index('http://127.0.0.1:8088')]='http://127.0.0.1:1'
p=subprocess.run(base,capture_output=True,text=True,check=True)
f=json.loads(p.stdout)
assert f['findings'] and f['investigation']['decisionSource']=='deterministic'
assert f['investigation']['fallbackReason']=='local-model-unavailable-or-invalid-output'
assert f['remediation']=='not_executed'
pathlib.Path('.cache/lab/model-outage.json').write_text(json.dumps(f,indent=2)+'\n')
base.extend(['--max-steps','2'])
p=subprocess.run(base,capture_output=True,text=True,check=True)
bounded=json.loads(p.stdout)
assert len(bounded['investigation']['steps'])==2 and bounded['model']['calls']==1
assert bounded['investigation']['stopReason']=='runbook-complete'
assert bounded['investigation']['decisionSource']=='deterministic'
pathlib.Path('.cache/lab/runbook-model-outage.json').write_text(json.dumps(bounded,indent=2)+'\n')
print('PASS: actual local model advisory, registered read-only query, model outage preserves findings and deterministic fallback')
