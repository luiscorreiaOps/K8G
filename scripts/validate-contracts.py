#!/usr/bin/env python3
"""Validate real serialized outputs against the checked-in alpha schemas."""
import json, pathlib, re, subprocess, tempfile
from jsonschema import Draft202012Validator

import os
os.environ.setdefault("K8G_NO_WELCOME", "1")
root=pathlib.Path(__file__).resolve().parents[1]
for name in ('bundle','report'):
    schema=json.loads((root/'schemas'/f'{name}.v1alpha1.json').read_text())
    Draft202012Validator.check_schema(schema)
    validator=Draft202012Validator(schema)
    if name=='bundle':
        docs=[json.loads((root/'testdata'/f).read_text()) for f in ('replay.json','bundle-netpol-enforcement.json','bundle-recent-changes.json')]
    else:
        docs=[json.loads(subprocess.check_output([str(root/'bin/k8g'),'replay','--file',str(root/'testdata/replay.json'),'-o','json']))]
    if name=='report':
        docs.append(json.loads(subprocess.check_output([str(root/'bin/k8g'),'investigate','deployment/checkout','--file',str(root/'testdata/replay.json'),'--max-steps','2','-o','json'])))
        docs.append(json.loads(subprocess.check_output([str(root/'bin/k8g'),'incidents','--file',str(root/'testdata/replay.json'),'-o','json'])))
        changed=json.loads(subprocess.check_output([str(root/'bin/k8g'),'investigate','deployment/checkout','--file',str(root/'testdata/bundle-recent-changes.json'),'--max-steps','2','-o','json']))
        assert changed['investigation']['recentChanges']['changes'], 'recent-changes golden lacks changes'
        assert any(f['analyzer']=='change.preceded-failure' for f in changed['findings']), 'recent-changes golden lacks change.preceded-failure'
        docs.append(changed)
        # Learned ranking adds optional rank (findings and incidents) and
        # anomalySignal (anomaly findings): a ranked offline run and the
        # reviewed watch golden's embedded report cover both.
        with tempfile.TemporaryDirectory() as tmp:
            ranked=json.loads(subprocess.check_output([str(root/'bin/k8g'),'incidents','--file',str(root/'testdata/replay.json'),'--db',os.path.join(tmp,'ranking.db'),'--ranking','-o','json']))
        assert all('rank' in f for f in ranked['findings']) and all('rank' in i for i in ranked['incidents']), 'ranked output lacks rank objects'
        docs.append(ranked)
        # An operator note recorded with an actionable label reaches the
        # prior-knowledge block of a later investigation of the incident.
        with tempfile.TemporaryDirectory() as tmp:
            db=os.path.join(tmp,'notes.db')
            persisted=json.loads(subprocess.check_output([str(root/'bin/k8g'),'incidents','--file',str(root/'testdata/replay.json'),'--db',db,'-o','json']))
            checkout=next(i['id'] for i in persisted['incidents'] if i['resource']['name']=='checkout')
            subprocess.check_output([str(root/'bin/k8g'),'incidents','feedback','--db',db,'--id',checkout,'--label','actionable','--actor','contracts','--note','Raised the memory limit to 512Mi'])
            noted=json.loads(subprocess.check_output([str(root/'bin/k8g'),'investigate','deployment/checkout','--file',str(root/'testdata/replay.json'),'--db',db,'--max-steps','2','-o','json']))
        note=noted['investigation']['priorKnowledge']['operatorNote']
        assert note['text']=='Raised the memory limit to 512Mi' and note['unverified'] is True, 'operator note missing from prior knowledge'
        docs.append(noted)
        # External analyzers add ext.* findings and, when one fails, an
        # unavailable coverage entry; both must validate.
        # Exec analyzers must live where every directory up to / belongs to
        # this user or root and nobody else can write; /tmp does not qualify.
        # XDG_RUNTIME_DIR is such a place when set; the checkout's .cache
        # is when the checkout itself is not under /tmp.
        cache=os.environ.get('XDG_RUNTIME_DIR') or str(root/'.cache');os.makedirs(cache,mode=0o700,exist_ok=True)
        with tempfile.TemporaryDirectory(dir=cache) as tmp:
            bindir=os.path.join(tmp,'bin');os.mkdir(bindir,0o700)
            def analyzer(name,body):
                path=os.path.join(bindir,name)
                with open(path,'w') as f:f.write('#!/bin/sh\nif [ "$1" = describe ]; then echo \'{"protocolVersions":["v1alpha1"],"version":"1.0.0","kinds":[{"group":"apps","kind":"Deployment"}]}\'; exit 0; fi\ncat >/dev/null\n'+body+'\n')
                os.chmod(path,0o700);return path
            ok=analyzer('ok','echo \'{"status":"STATUS_OK","findings":[{"ruleId":"deployment-missing-owner","severity":"SEVERITY_WARNING","resource":{"kind":"Deployment","namespace":"demo","name":"checkout"},"explanation":"Deployment has no owner label.","nextSteps":["Add an owner label."]}]}\'')
            broken=analyzer('broken','echo \'{"status":"STATUS_ERROR","error":"backend unavailable"}\'')
            external=json.loads(subprocess.check_output([str(root/'bin/k8g'),'replay','--file',str(root/'testdata/replay.json'),'--external-analyzer-exec','acme='+ok,'--external-analyzer-exec','broken='+broken,'-o','json']))
        assert any(f['analyzer']=='ext.acme.deployment-missing-owner' for f in external['findings']), 'external finding missing'
        assert any(c['resource']=='external-analyzer/broken' and c['status']=='unavailable' for c in external['coverage']), 'failed external analyzer not in coverage'
        assert external['status']=='partial', 'failed external analyzer must make the report partial'
        docs.append(external)
        ranked_watch=json.loads((root/'testdata/watch-ranked.json').read_text())
        assert any('anomalySignal' in f and 'rank' in f for f in ranked_watch['report']['findings']), 'watch golden lacks a ranked anomaly finding'
        docs.append(ranked_watch['report'])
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
validator.validate(json.loads((root/'testdata/watch-ranked.json').read_text()))
for path in (root/'.cache/lab').glob('watch-*.jsonl'):
    for line in path.read_text().splitlines(): validator.validate(json.loads(line))
assert not validator.is_valid({'schemaVersion':'k8g.io/v1alpha1','sequence':61,'report':{}})
print('PASS: watch schema, ranked golden sample, available actual samples, budget negative and schema consistency')

plan_schema=json.loads((root/'schemas/plan.v1alpha1.json').read_text())
Draft202012Validator.check_schema(plan_schema)
validator=Draft202012Validator(plan_schema)
draft=json.loads((root/'testdata/plan.json').read_text())
validator.validate(draft)
for path in (root/'.cache/lab').glob('plan-*.json'):
    validator.validate(json.loads(path.read_text()))
# A bump-cpu-limit draft carries its own two fields and a patch on
# resources.limits.cpu; the same plan with its patch pointed at the request
# is not that operation.
cpu_limit=json.loads((root/'testdata/plan-bump-cpu-limit.json').read_text())
validator.validate(cpu_limit)
assert cpu_limit['operation']=='bump-cpu-limit'
wrong=json.loads(json.dumps(cpu_limit))
wrong['patch'][3]['path']=wrong['patch'][3]['path'].replace('/limits/','/requests/')
assert not validator.is_valid(wrong), 'a bump-cpu-limit patch on the CPU request must be rejected'
missing=json.loads(json.dumps(cpu_limit)); del missing['afterCpuLimit']
assert not validator.is_valid(missing), 'a bump-cpu-limit plan without afterCpuLimit must be rejected'
draft['execution']='approved'
assert not validator.is_valid(draft), 'draft schema must reject claimed authorization'
print('PASS: plan schema, reviewed fixtures (scale-up, bump-cpu-limit), available actual drafts and negatives')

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
# bump-cpu-limit is an operation a target may allow, and identityScopes
# narrows it per gateway identity; neither may carry fields of its own.
scoped=json.loads(json.dumps(policy_docs[0]))
scoped['targets'][0]['operations'].append('bump-cpu-limit')
scoped['identityScopes']=[{'identity':'ci','targets':[{'kind':scoped['targets'][0]['kind'],'name':scoped['targets'][0]['name']}],'operations':['bump-cpu-limit']},{'identity':'oncall'}]
policy_validator.validate(scoped)
scoped['identityScopes'][0]['grant']='everything'
assert not policy_validator.is_valid(scoped), 'policy schema must reject an unknown field in an identity scope'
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

import hashlib, tempfile
example_schema=json.loads((root/'schemas/ai-dataset-example.v1alpha1.json').read_text())
manifest_schema=json.loads((root/'schemas/ai-dataset-manifest.v1alpha1.json').read_text())
for schema in (example_schema,manifest_schema): Draft202012Validator.check_schema(schema)
example_validator=Draft202012Validator(example_schema)
manifest_validator=Draft202012Validator(manifest_schema,format_checker=Draft202012Validator.FORMAT_CHECKER)
golden_examples=[json.loads(line) for line in (root/'testdata/ai-dataset-examples.jsonl').read_text().splitlines() if line.strip()]
golden_manifest=json.loads((root/'testdata/ai-dataset-manifest.json').read_text())
for doc in golden_examples: example_validator.validate(doc)
manifest_validator.validate(golden_manifest)
assert {d['metadata']['task'] for d in golden_examples}=={'choose','explain'}, 'goldens must cover both tasks'
assert 'ABSTAIN' in {d['metadata']['expected'] for d in golden_examples}, 'goldens must cover the ABSTAIN class'
covered={k for d in golden_examples for k in d['metadata']}
uncovered=sorted(set(example_schema['$defs']['Metadata']['properties'])-covered)
assert not uncovered, f'example goldens miss metadata properties: {uncovered}'
assert not sorted(set(manifest_schema['properties'])-set(golden_manifest)), 'manifest golden misses top-level properties'
with tempfile.TemporaryDirectory() as tmp:
    out=pathlib.Path(tmp)/'dataset'
    subprocess.check_output([str(root/'bin/k8g'),'ai','dataset','export','--out',str(out),'--scenarios',str(root/'testdata/scenarios.json'),'-o','json'],env={**os.environ,'HOME':tmp,'XDG_CONFIG_HOME':tmp})
    manifest=json.loads((out/'manifest.json').read_text())
    manifest_validator.validate(manifest)
    lines=0
    groups={}
    for name in ('train.jsonl','validation.jsonl'):
        raw=(out/name).read_bytes()
        assert hashlib.sha256(raw).hexdigest()==manifest['files'][name]['sha256'], f'{name} hash differs from the manifest'
        for line in raw.decode().splitlines():
            doc=json.loads(line)
            example_validator.validate(doc); lines+=1
            groups.setdefault((doc['metadata']['task'],doc['metadata']['rule']),set()).add(name)
            if doc['metadata']['task']=='explain':
                prompt=doc['messages'][1]['content'].lower()
                assert doc['messages'][2]['content'].lower() not in prompt, 'an explain answer must not be in its prompt'
                assert not [k for k in doc['metadata']['keywords'] if k in prompt], 'explain keywords must be absent from the prompt'
    assert lines==manifest['counts']['total'], 'manifest total differs from the written examples'
    assert manifest['counts']['validation']>0 and manifest['counts']['train']>0, 'both splits must be non-empty'
    assert all(len(files)==1 for files in groups.values()), 'a (task, rule) group appears in both splits'
bad=json.loads(json.dumps(golden_examples[0]));bad['metadata']['expected']='E'
assert not example_validator.is_valid(bad), 'choose answers outside the labels and ABSTAIN must be rejected'
bad=json.loads(json.dumps(golden_examples[-1]));bad['metadata'].pop('keywords')
assert not example_validator.is_valid(bad), 'explain examples need keywords'
bad=json.loads(json.dumps(golden_examples[0]));bad['messages'].append({'role':'assistant','content':'B'})
assert not example_validator.is_valid(bad), 'examples have exactly three messages'
bad=json.loads(json.dumps(golden_manifest));bad['settings']['scenarios']=['/home/user/scenarios.json']
assert not manifest_validator.is_valid(bad), 'manifests must not record scenario directories'
bad=json.loads(json.dumps(golden_manifest));bad['settings']['split']='sha256("split\\x00"+metadata.id) < ratio'
assert not manifest_validator.is_valid(bad), 'manifests must record the group-holdout split method'
bad=json.loads(json.dumps(golden_manifest));bad['unknownField']=True
assert not manifest_validator.is_valid(bad), 'unknown manifest fields must be rejected'
print(f'PASS: ai-dataset example and manifest schemas, reviewed goldens, a real export of {lines} example(s) and negatives')

models_schema=json.loads((root/'schemas/models-config.v1alpha1.json').read_text())
egress_schema=json.loads((root/'schemas/models-egress-policy.v1alpha1.json').read_text())
for schema in (models_schema,egress_schema): Draft202012Validator.check_schema(schema)
models_validator=Draft202012Validator(models_schema)
egress_validator=Draft202012Validator(egress_schema)
golden_models=json.loads((root/'testdata/models-config.json').read_text())
golden_egress=json.loads((root/'testdata/models-egress-policy.json').read_text())
models_validator.validate(golden_models)
egress_validator.validate(golden_egress)
assert {p.get('provider','') for p in golden_models['profiles']}>={'gemini','anthropic','azure-openai','bedrock','openai-compatible',''}, 'models golden must cover every wire format'
assert not sorted(set(egress_schema['properties'])-set(golden_egress)), 'egress golden misses properties'
with tempfile.TemporaryDirectory() as tmp:
    # The binary must accept what the schema accepts: the profile list and
    # policy goldens load, and the profile file is refused unless private.
    cfg=pathlib.Path(tmp)/'models.json'; cfg.write_text(json.dumps(golden_models)); cfg.chmod(0o600)
    pol=pathlib.Path(tmp)/'policy.json'; pol.write_text(json.dumps(golden_egress)); pol.chmod(0o600)
    env={**os.environ,'HOME':tmp,'XDG_CONFIG_HOME':tmp}
    listed=subprocess.run([str(root/'bin/k8g'),'models','list','--model-config',str(cfg)],capture_output=True,text=True,env=env)
    assert listed.returncode==0 and all(p['name'] in listed.stdout for p in golden_models['profiles']), listed.stdout+listed.stderr
    shown=subprocess.run([str(root/'bin/k8g'),'models','egress-preview','--task','choose','--model-config',str(cfg),'--model-profile-name','local','--model-egress-policy',str(pol)],capture_output=True,text=True,env=env)
    assert shown.returncode==0, shown.stdout+shown.stderr
    cfg.chmod(0o644)
    refused=subprocess.run([str(root/'bin/k8g'),'models','list','--model-config',str(cfg)],capture_output=True,text=True,env=env)
    assert refused.returncode!=0, 'a group-readable model config must be refused'
bad=json.loads(json.dumps(golden_models));bad['profiles'][0]['apiKey']='sk-inline'
assert not models_validator.is_valid(bad), 'an inline API key must be rejected'
bad=json.loads(json.dumps(golden_models));bad['profiles'][1].pop('apiKeyFile')
assert not models_validator.is_valid(bad), 'a hosted profile without a key source must be rejected'
bad=json.loads(json.dumps(golden_models));bad['profiles'][1]['embedding']={'provider':'anthropic','model':'x','apiKeyEnv':'K'}
assert not models_validator.is_valid(bad), 'anthropic embeddings must be rejected'
bad=json.loads(json.dumps(golden_models));bad['profiles'][0]['apiKeyEnv']='sk-abc def'
assert not models_validator.is_valid(bad), 'apiKeyEnv must be a variable name'
bad=json.loads(json.dumps(golden_egress));bad.pop('allowExternal')
assert not egress_validator.is_valid(bad), 'allowExternal must be explicit'
bad=json.loads(json.dumps(golden_egress));bad['dlpMode']='log'
assert not egress_validator.is_valid(bad), 'unknown DLP modes must be rejected'
print('PASS: models-config and models-egress-policy schemas, reviewed goldens accepted by the binary, and negatives')

# SLO and SLA reports: real output over incident minutes from a --db made
# from the replay fixture (its cases are detected now), with an SLA whose
# response clock has started for them.
import datetime
slo_validator=Draft202012Validator(json.loads((root/'schemas/slo-report.v1alpha1.json').read_text()),format_checker=Draft202012Validator.FORMAT_CHECKER)
sla_validator=Draft202012Validator(json.loads((root/'schemas/sla-report.v1alpha1.json').read_text()),format_checker=Draft202012Validator.FORMAT_CHECKER)
for schema in (slo_validator.schema,sla_validator.schema): Draft202012Validator.check_schema(schema)
with tempfile.TemporaryDirectory() as tmp:
    env={**os.environ,'HOME':tmp,'XDG_CONFIG_HOME':tmp}
    db=os.path.join(tmp,'sre.db')
    subprocess.check_output([str(root/'bin/k8g'),'incidents','--file',str(root/'testdata/replay.json'),'--db',db,'-o','json'],env=env)
    since=(datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(days=2)).strftime('%Y-%m-%dT%H:%M:%SZ')
    decl=pathlib.Path(tmp)/'sre.yaml'
    decl.write_text(json.dumps({'apiVersion':'k8g.sre/v1alpha1',
        'slos':[{'name':'demo-up','objective':99.5,'window':'7d','sli':{'incidents':{'namespace':'demo','watchedSince':since}}},
                {'name':'checkout-up','objective':99,'window':'calendar-month','sli':{'incidents':{'resource':'Deployment/checkout','minSeverity':'warning','watchedSince':since}}}],
        'slas':[{'name':'demo','party':'customer-a','service':'demo','owner':'contracts','period':'month','timezone':'America/Sao_Paulo',
                 'availability':[{'slos':['demo-up','checkout-up'],'target':99,'credits':[{'below':99,'credit':10}]}],
                 'maintenance':[{'weekly':{'days':['sun'],'start':'02:00','duration':'2h'}}],
                 'response':{'scope':{'namespace':'demo'},'clock':'24x7','severities':{'warning':'sev2'},'targets':{'sev2':{'acknowledge':'1h','resolve':'8h'}},'target':90}}]}))
    decl.chmod(0o600)
    slo_report=json.loads(subprocess.check_output([str(root/'bin/k8g'),'slo','status','--sre-file',str(decl),'--db',db,'-o','json'],env=env))
    slo_validator.validate(slo_report)
    assert slo_report['slos'][0]['quality']['cases']==5, 'the replay cases must reach the incident SLI'
    sla_report=json.loads(subprocess.check_output([str(root/'bin/k8g'),'sla','report','demo','--sre-file',str(decl),'--db',db,'-o','json'],env=env))
    sla_validator.validate(sla_report)
    assert sla_report['slas'][0]['response']['casesEvaluated']==5, 'the replay cases must reach the SLA response'
bad=json.loads(json.dumps(slo_report));bad['slos'][0]['state']='healthy'
assert not slo_validator.is_valid(bad), 'an unknown SLO state must be rejected'
bad=json.loads(json.dumps(slo_report));bad['slos'][0]['coverage']['percent']=101
assert not slo_validator.is_valid(bad), 'coverage above 100% must be rejected'
bad=json.loads(json.dumps(sla_report));bad['slas'][0]['availability'][0]['results'][0]['state']='ok'
assert not sla_validator.is_valid(bad), 'an SLA result is met, at-risk, breached or unknown'
bad=json.loads(json.dumps(sla_report));bad['slas'][0]['unknownField']=True
assert not sla_validator.is_valid(bad), 'unknown SLA fields must be rejected'
print('PASS: slo-report and sla-report schemas, real output over replay cases, and negatives')

# select and correlate (schemas/selection and correlation): every relation
# kind the 24-Pod correlate golden shows, a comparison and a no-relation
# answer validate.
correlate_fixture=str(root/'testdata/bundle-correlate.json')
for name,runs in (('selection',[['select','--file',correlate_fixture,'-l','app=checkout','--status','failing','--compare','-o','json'],['select','--file',correlate_fixture,'--kind','*','--ref','shop/Pod/missing','--ref','shop/Service/db','-o','json']]),('correlation',[['correlate','--file',correlate_fixture,'--status','failing','--with',w,'-o','json'] for w in ('node/node-3','configmap/checkout-config-h4k2','deployment/db','service/payments','secret/checkout-db-creds','pvc/checkout-cache','pod/checkout-7d9-00010','networkpolicy/db-ingress')])):
    schema=json.loads((root/'schemas'/f'{name}.v1alpha1.json').read_text())
    Draft202012Validator.check_schema(schema)
    validator=Draft202012Validator(schema)
    docs=[json.loads(subprocess.check_output([str(root/'bin/k8g')]+run)) for run in runs]
    for doc in docs:validator.validate(doc)
    if name=='correlation':
        kinds={r['kind'] for d in docs for r in d['correlation']['relations']}
        for want in ('same-node','mounts-configmap','change-before-failure','network-reach-to','mounts-secret','mounts-pvc','same-owner','network-reach-from'):
            assert want in kinds, f'correlation goldens lack {want}: {sorted(kinds)}'
    else:
        assert docs[0]['comparison']['differences'] and docs[1]['selection']['unresolved'], 'selection goldens lack a comparison or an unresolved ref'
    malformed=dict(docs[0]);malformed['unknownField']=True
    assert not validator.is_valid(malformed), f'{name} accepted an unknown field'
    print(f'PASS: {name} schema and actual outputs')
