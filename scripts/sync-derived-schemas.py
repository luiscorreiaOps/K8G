#!/usr/bin/env python3
"""Synchronize embedded report definitions without changing public schema identities."""
import argparse
import copy
import json
from pathlib import Path

parser=argparse.ArgumentParser()
parser.add_argument('--check',action='store_true')
args=parser.parse_args()
root=Path(__file__).resolve().parents[1]/'schemas'
report=json.loads((root/'report.v1alpha1.json').read_text())
comparison=json.loads((root/'comparison.v1alpha1.json').read_text())
watch=json.loads((root/'watch.v1alpha1.json').read_text())
plan=json.loads((root/'plan.v1alpha1.json').read_text())
expected_plan=copy.deepcopy(plan)
expected_plan['$defs']={name:report['$defs'][name] for name in ('ResourceRef','Container','Condition','Observation','Evidence','PolicyResult','VulnerabilitySummary','HPAResourceMetric','GatekeeperViolation','PolicyRule','Subject','SchedulingNodeVerdict')}
expected=copy.deepcopy(comparison)
expected['$defs']={name:report['$defs'][name] for name in ('Incident','ResourceRef')}
definitions=copy.deepcopy(report['$defs'])
definitions['Report']={k:v for k,v in report.items() if k not in ('$defs','$id','$schema')}
definitions['Comparison']={k:v for k,v in expected.items() if k not in ('$defs','$id','$schema')}
expected_watch=copy.deepcopy(watch)
# GuardianSignal/AnomalyObservation are independent, hand-maintained
# watch-only definitions (Sample-level additions with no report.v1alpha1.json
# source of truth to derive from); preserve them as-is instead of overwriting
# with only the report-derived set.
independent_watch_defs={name:watch['$defs'][name] for name in ('GuardianSignal','AnomalyObservation') if name in watch.get('$defs',{})}
expected_watch['$defs']={**definitions,**independent_watch_defs}
for name,current,target in [('comparison',comparison,expected),('watch',watch,expected_watch),('plan',plan,expected_plan)]:
    if args.check:
        if current!=target: raise SystemExit(f'{name} schema drift; run scripts/sync-derived-schemas.py')
    else:
        (root/f'{name}.v1alpha1.json').write_text(json.dumps(target,indent=2)+'\n')
