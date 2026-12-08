#!/usr/bin/env python3
"""Summarize actual go test events; never infer passes from missing output."""
import json
import pathlib
import sys

source, destination = map(pathlib.Path, sys.argv[1:])
records = [json.loads(line) for line in source.read_text().splitlines() if line.strip()]
started, completed = set(), {}
for event in records:
    name = event.get('Test', '')
    if not name.startswith('TestResilience/R'):
        continue
    if event['Action'] == 'run':
        started.add(name)
    elif event['Action'] in ('pass', 'fail', 'skip'):
        completed[name] = {'name': name, 'status': event['Action'], 'elapsed_seconds': event.get('Elapsed', 0)}
summary = {'command':'go test -race -count=1 -timeout=90s -json ./tests/resilience',
           'scope':'local fault injection with httptest and production Go interfaces; not real cluster chaos or Guardian admission tests',
           'started':len(started), 'passed':sum(x['status']=='pass' for x in completed.values()),
           'failed':sum(x['status']=='fail' for x in completed.values()),
           'skipped':sum(x['status']=='skip' for x in completed.values()),
           'incomplete':sorted(started-set(completed)), 'cases':list(completed.values())}
summary['suite_passed'] = (summary['passed']>=50 and not summary['failed'] and not summary['skipped'] and not summary['incomplete'] and any(r['Action']=='pass' and r.get('Test')=='TestResilience' for r in records))
destination.parent.mkdir(parents=True,exist_ok=True)
destination.write_text(json.dumps(summary,indent=2)+'\n')
print(json.dumps({k:v for k,v in summary.items() if k not in ('cases','scope','command')},indent=2))
for case in summary['cases']:
    if case['status']!='pass':print(case['name'],case['status'])
if not summary['suite_passed']:raise SystemExit(1)
