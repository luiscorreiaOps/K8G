#!/usr/bin/env python3
"""Provision bounded fixtures only in the dedicated kind lab, then assert real RBAC."""
import json, os, pathlib, subprocess, tempfile

import os
# Suppress the first-run welcome message and its state file.
os.environ.setdefault("K8G_NO_WELCOME", "1")
CTX='kind-k8g-lab'
assert os.environ.get('KUBECONFIG'), 'dedicated KUBECONFIG required'
def kubectl(*args, input=None):
    return subprocess.check_output(['kubectl','--context',CTX,*args],input=input,text=True)
cluster=json.loads(kubectl('config','view','--minify','--raw','-o','json'))
assert cluster['clusters'][0]['cluster']['server'].startswith(('https://127.0.0.1:','https://localhost:'))
assert kubectl('get','node','k8g-lab-control-plane','-o','name').strip()=='node/k8g-lab-control-plane'
def apply(items):
    kubectl('apply','-f','-',input=json.dumps({'apiVersion':'v1','kind':'List','items':items}))
apply([{'apiVersion':'v1','kind':'Namespace','metadata':{'name':'pagination','labels':{'k8g.io/lab':'true'}}}])
items=[]
for i in range(75):
    items.append({'apiVersion':'v1','kind':'Pod','metadata':{'name':f'page-{i:03}','namespace':'pagination'},'spec':{'nodeSelector':{'k8g.io/nonexistent-node':'true'},'containers':[{'name':'pause','image':'registry.k8s.io/pause:3.10','resources':{'requests':{'cpu':'1m','memory':'1Mi'},'limits':{'cpu':'10m','memory':'8Mi'}}}]}})
for i in range(35):
    labels={'app':f'page-{i}'}
    items.append({'apiVersion':'apps/v1','kind':'Deployment','metadata':{'name':f'page-{i:03}','namespace':'pagination'},'spec':{'replicas':0,'selector':{'matchLabels':labels},'template':{'metadata':{'labels':labels},'spec':{'containers':[{'name':'pause','image':'registry.k8s.io/pause:3.10'}]}}}})
apply(items)
def scan(*args):
    p=subprocess.run(['./bin/k8g','scan','-n','pagination','--page-size','20','-o','json',*args],text=True,capture_output=True)
    assert p.returncode==0,p.stderr
    return json.loads(p.stdout)
r=scan('--context',CTX)
counts={c['resource'].split('Resource=')[-1]:c for c in r['coverage']}
assert counts['pods']['objects']==75 and counts['pods']['pages']==4,counts
assert counts['deployments']['objects']==35 and counts['deployments']['pages']==2,counts
assert r['status']=='complete'
apply([
 {'apiVersion':'v1','kind':'ServiceAccount','metadata':{'name':'pods-only','namespace':'pagination'}},
 {'apiVersion':'rbac.authorization.k8s.io/v1','kind':'Role','metadata':{'name':'pods-only','namespace':'pagination'},'rules':[{'apiGroups':[''],'resources':['pods'],'verbs':['get','list']}]},
 {'apiVersion':'rbac.authorization.k8s.io/v1','kind':'RoleBinding','metadata':{'name':'pods-only','namespace':'pagination'},'subjects':[{'kind':'ServiceAccount','name':'pods-only','namespace':'pagination'}],'roleRef':{'apiGroup':'rbac.authorization.k8s.io','kind':'Role','name':'pods-only'}}])
token=kubectl('-n','pagination','create','token','pods-only','--duration=10m').strip()
limited={'apiVersion':'v1','kind':'Config','clusters':cluster['clusters'],'users':[{'name':'limited','user':{'token':token}}],'contexts':[{'name':'limited','context':{'cluster':cluster['clusters'][0]['name'],'user':'limited'}}],'current-context':'limited'}
with tempfile.NamedTemporaryFile(mode='w',prefix='k8g-rbac-',suffix='.json') as f:
    json.dump(limited,f);f.flush()
    partial=scan('--kubeconfig',f.name,'--context','limited')
    assert partial['status']=='partial'
    assert any(c['reason']=='access-denied' for c in partial['coverage'] if c['status']!='complete')
    assert not any(x['analyzer']=='service.no-endpoints' for x in partial['findings'])
    # Require-complete must signal incompleteness independently of findings.
    p=subprocess.run(['./bin/k8g','scan','--kubeconfig',f.name,'--context','limited','-n','pagination','--require-complete','-o','json'],capture_output=True,text=True)
    assert p.returncode==3,p.stderr
pathlib.Path('.cache/lab/pagination-report.json').write_text(json.dumps(r,indent=2)+'\n')
pathlib.Path('.cache/lab/rbac-report.json').write_text(json.dumps(partial,indent=2)+'\n')
print('PASS: real API 75 Pods / 35 Deployments, full pagination; restricted ServiceAccount partial coverage and exit 3')
