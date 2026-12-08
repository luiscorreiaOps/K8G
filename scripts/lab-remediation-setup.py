#!/usr/bin/env python3
"""Provision only the dedicated kind fixture and short-lived isolated identities.

This resets scale-demo to one replica. It never signs an approval or executes a
remediation plan. Credential contents are not printed.
"""
import json
import os
from pathlib import Path
import subprocess
import tempfile
from urllib.parse import urlparse

root=Path(__file__).resolve().parents[1]
os.chdir(root)
kubeconfig=os.environ.get('KUBECONFIG')
if not kubeconfig: raise SystemExit('Set the dedicated lab KUBECONFIG explicitly')
base=['kubectl','--kubeconfig',kubeconfig,'--context','kind-k8g-lab']
def run(args,**kw):
    return subprocess.check_output(base+args,text=True,**kw)
source=json.loads(run(['config','view','--minify','--raw','-o','json']))
cluster=source['clusters'][0]
server=cluster['cluster']['server']
if urlparse(server).scheme!='https' or urlparse(server).hostname not in ('127.0.0.1','localhost','::1'):
    raise SystemExit('Refusing non-loopback lab API')
node=json.loads(run(['get','node','k8g-lab-control-plane','-o','json']))
if node['metadata']['labels'].get('kubernetes.io/hostname')!='k8g-lab-control-plane':
    raise SystemExit('Dedicated kind node identity missing')
run(['apply','-f','examples/lab/remediation.yaml'])
run(['-n','k8g-action-lab','rollout','status','deployment/scale-demo','--timeout=120s'])
directory=Path(tempfile.mkdtemp(prefix='action-credentials-',dir=root/'.cache/lab'))
paths={}
for account in ('executor','verifier'):
    token=run(['-n','k8g-action-lab','create','token',account,'--duration=10m']).strip()
    config={'apiVersion':'v1','kind':'Config','clusters':[cluster],
            'users':[{'name':account,'user':{'token':token}}],
            'contexts':[{'name':'kind-k8g-lab','context':{'cluster':cluster['name'],'user':account,'namespace':'k8g-action-lab'}}],
            'current-context':'kind-k8g-lab'}
    path=directory/f'{account}.json'
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w') as f: json.dump(config,f);f.write('\n')
    paths[f'{account}Kubeconfig']=str(path)
paths['lifetime']='10m'
paths['scope']='k8g-action-lab/scale-demo only; fixture reset to one replica'
print(json.dumps(paths,indent=2))
