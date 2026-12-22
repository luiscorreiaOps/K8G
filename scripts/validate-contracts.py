#!/usr/bin/env python3
"""Validate real serialized outputs against the checked-in alpha schemas."""
import json, pathlib, re, subprocess
from jsonschema import Draft202012Validator

import os
# Suppress the first-run welcome message and its state file.
os.environ.setdefault("K8G_NO_WELCOME", "1")
root=pathlib.Path(__file__).resolve().parents[1]
for name in ('bundle','report'):
    schema=json.loads((root/'schemas'/f'{name}.v1alpha1.json').read_text())
    Draft202012Validator.check_schema(schema)
    validator=Draft202012Validator(schema)
    if name=='bundle':
        docs=[json.loads((root/'testdata'/f).read_text()) for f in ('replay.json','bundle-netpol-enforcement.json')]
    else:
        docs=[json.loads(subprocess.check_output([str(root/'bin/k8g'),'replay','--file',str(root/'testdata/replay.json'),'-o','json']))]
    if name=='report':
        docs.append(json.loads(subprocess.check_output([str(root/'bin/k8g'),'investigate','deployment/checkout','--file',str(root/'testdata/replay.json'),'--max-steps','2','-o','json'])))
        docs.append(json.loads(subprocess.check_output([str(root/'bin/k8g'),'incidents','--file',str(root/'testdata/replay.json'),'-o','json'])))
        for path in (root/'.cache/lab').glob('*.json'):
            candidate=json.loads(path.read_text())
            if isinstance(candidate,dict) and 'findings' in candidate and 'topology' in candidate:
                docs.append(candidate)
    for doc in docs:validator.validate(doc)
    # Graduation criteria (docs/adr/0002-schema-stability.md): reviewed goldens,
    # not lab captures, cover every top-level property, and the open enums named
    # in the description are marked open where they are defined.
    goldens=docs[:2] if name=='bundle' else docs[:3]
    uncovered=sorted(set(schema['properties'])-{key for doc in goldens for key in doc})
    assert not uncovered, f'{name} golden documents miss top-level properties: {uncovered}'
    for ref in re.findall(r'\(#(/[^)]+)\)',schema['description']):
        node=schema
        for part in ref.split('/')[1:]: node=node[part]
        assert 'open enum' in node.get('description','').lower(), f'{name} open enum {ref} lacks an open-enum description'
    malformed=dict(docs[0]);malformed['unknownField']=True
    assert not validator.is_valid(malformed),'unknown fields must be rejected'
    contradictory=json.loads(json.dumps(docs[0]))
    contradictory['coverage'][0]['status']='complete'
    contradictory['coverage'][0]['continuationRemaining']=True
    assert not validator.is_valid(contradictory), 'complete coverage cannot have remaining pages'
    print(f'PASS: {name} schema, actual output, golden top-level coverage, open enums, unknown-field and contradictory-coverage negatives')

schema=json.loads((root/'schemas/comparison.v1alpha1.json').read_text())
Draft202012Validator.check_schema(schema)
validator=Draft202012Validator(schema)
fixture=str(root/'testdata/replay.json')
comparison=json.loads(subprocess.check_output([str(root/'bin/k8g'),'compare','--before',fixture,'--after',fixture,'-o','json']))
validator.validate(comparison)
for path in (root/'.cache/lab').glob('comparison-*.json'):
    validator.validate(json.loads(path.read_text()))
comparison['changes'][0]['state']='resolved'
assert not validator.is_valid(comparison), 'unsupported recovery claim accepted'
print('PASS: comparison schema, actual outputs and unsupported recovery claim negative')

watch=json.loads((root/'schemas/watch.v1alpha1.json').read_text())
report=json.loads((root/'schemas/report.v1alpha1.json').read_text())
definitions=report.pop('$defs')
report.pop('$id',None);report.pop('$schema',None)
assert watch['$defs']['Report']==report, 'watch report schema drift'
assert watch['$defs']['Comparison']=={k:v for k,v in schema.items() if k!='$defs'}, 'watch comparison schema drift'
for name in definitions:
    assert watch['$defs'][name]==definitions[name], f'watch definition drift: {name}'
assert schema['$defs']['Incident']==definitions['Incident'], 'comparison incident schema drift'
Draft202012Validator.check_schema(watch)
validator=Draft202012Validator(watch)
for path in (root/'.cache/lab').glob('watch-*.jsonl'):
    for line in path.read_text().splitlines(): validator.validate(json.loads(line))
assert not validator.is_valid({'schemaVersion':'k8g.io/v1alpha1','sequence':61,'report':{}})
print('PASS: watch schema, available actual samples, budget negative and schema consistency')

plan_schema=json.loads((root/'schemas/plan.v1alpha1.json').read_text())
Draft202012Validator.check_schema(plan_schema)
validator=Draft202012Validator(plan_schema)
draft=json.loads((root/'testdata/plan.json').read_text())
validator.validate(draft)
for path in (root/'.cache/lab').glob('plan-*.json'):
    validator.validate(json.loads(path.read_text()))
draft['execution']='approved'
assert not validator.is_valid(draft), 'draft schema must reject claimed authorization'
print('PASS: plan schema, reviewed fixture, available actual drafts and authorization negative')

policy_schema=json.loads((root/'schemas/lab-policy.v1alpha1.json').read_text())
Draft202012Validator.check_schema(policy_schema)
policy_validator=Draft202012Validator(policy_schema)
policy_docs=[json.loads((root/'testdata/lab-policy.json').read_text()),json.loads((root/'testdata/lab-policy-quorum.json').read_text())]+[json.loads(p.read_text()) for p in (root/'.cache/lab').glob('*/policy.json')]
for doc in policy_docs:
    policy_validator.validate(doc)
tampered=dict(policy_docs[0]);tampered['enabled']='yes'
assert not policy_validator.is_valid(tampered), 'policy schema must reject a non-boolean enabled flag'
tampered=dict(policy_docs[1]);tampered['requiredApprovals']=0
assert not policy_validator.is_valid(tampered), 'policy schema must reject requiredApprovals below 1'
print(f'PASS: lab-policy schema, reviewed fixtures and {len(policy_docs)-2} real authority file(s)')

approval_schema=json.loads((root/'schemas/lab-approval.v1alpha1.json').read_text())
Draft202012Validator.check_schema(approval_schema)
approval_validator=Draft202012Validator(approval_schema)
approval_docs=[json.loads((root/'testdata/lab-approval.json').read_text()),json.loads((root/'testdata/lab-approval-quorum.json').read_text())]+[json.loads(p.read_text()) for p in (root/'.cache/lab').glob('approval*.json')]
for doc in approval_docs:
    approval_validator.validate(doc)
tampered=dict(approval_docs[0]);tampered['nonce']='not-hex'
assert not approval_validator.is_valid(tampered), 'approval schema must reject a non-hex nonce'
tampered=json.loads(json.dumps(approval_docs[1]));tampered['coSignatures'][0]['signature']='not-a-signature'
assert not approval_validator.is_valid(tampered), 'approval schema must reject a malformed co-signature'
print(f'PASS: lab-approval schema, reviewed fixtures and {len(approval_docs)-2} real approval file(s)')

execution_schema=json.loads((root/'schemas/lab-execution.v1alpha1.json').read_text())
Draft202012Validator.check_schema(execution_schema)
execution_validator=Draft202012Validator(execution_schema)
execution_docs=[json.loads((root/'testdata/lab-execution.json').read_text()),json.loads((root/'testdata/lab-execution-quorum.json').read_text())]+[json.loads(p.read_text()) for p in (root/'.cache/lab').glob('*/state/audit-*-result.json')]
for doc in execution_docs:
    execution_validator.validate(doc)
tampered=dict(execution_docs[0]);tampered['status']='made-up-status'
assert not execution_validator.is_valid(tampered), 'execution schema must reject an unknown status'
print(f'PASS: lab-execution schema, reviewed fixtures and {len(execution_docs)-2} real audit file(s)')
