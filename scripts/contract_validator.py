"""JEIS UTC v1.0 JSON Schema and semantic validator."""
import argparse
import json
import sys
from pathlib import Path
from jsonschema import Draft202012Validator

STATES = ('INTAKE','CONTEXT','RESEARCH','EVIDENCE_GATE','DECISION','EXECUTION','VERIFICATION','REPORT','BLOCKED','COMPLETE')

def semantic_errors(d):
    errors = []
    criteria_list = d['objective']['acceptance_criteria']
    criteria = {c['id'] for c in criteria_list}
    if len(criteria) != len(criteria_list): errors.append('duplicate acceptance criterion id')
    checks = d['verification']['checks']
    seen = set()
    for check in checks:
        cid = check['criterion_id']
        if cid not in criteria: errors.append(f'unknown criterion_id: {cid}')
        if cid in seen: errors.append(f'duplicate check for criterion: {cid}')
        seen.add(cid)
        if check['result'] == 'PASS' and not check['evidence_ref']: errors.append(f'PASS without evidence_ref: {cid}')
    evidence = d['evidence']
    ids = [c['id'] for c in evidence['claims']]
    if len(ids) != len(set(ids)): errors.append('duplicate claim id')
    for claim in evidence['claims']:
        if claim['status'] == 'VERIFIED' and (not claim['sources'] or not claim['applicability'].strip()):
            errors.append(f"VERIFIED claim lacks provenance/applicability: {claim['id']}")
    decision, execution, verification, lifecycle = (d[k] for k in ('decision','execution','verification','lifecycle'))
    if decision['status'] == 'APPROVED' and not decision['strategy']: errors.append('APPROVED decision requires strategy')
    if lifecycle['state'] in ('EXECUTION','VERIFICATION','REPORT','COMPLETE') or execution['status'] in ('IN_PROGRESS','COMPLETED'):
        if evidence['sufficiency'] != 'READY' or decision['status'] != 'APPROVED' or not execution['authorized']:
            errors.append('execution requires READY evidence, APPROVED decision, and authorization')
    if lifecycle['state'] == 'COMPLETE':
        if execution['status'] != 'COMPLETED' or verification['status'] != 'PASSED':
            errors.append('COMPLETE requires completed execution and passed verification')
        for cid in criteria:
            if not any(c['criterion_id'] == cid and c['result'] == 'PASS' and c['evidence_ref'] for c in checks):
                errors.append(f'COMPLETE missing passing evidence for: {cid}')
    if verification['status'] == 'PASSED' and any(not any(c['criterion_id'] == cid and c['result'] == 'PASS' for c in checks) for cid in criteria):
        errors.append('PASSED verification requires all criteria PASS')
    if verification['status'] == 'NOT_RUN' and any(c['result'] != 'NOT_RUN' for c in checks):
        errors.append('NOT_RUN verification conflicts with executed checks')
    if verification['status'] == 'FAILED' and not any(c['result'] == 'FAIL' for c in checks):
        errors.append('FAILED verification requires a FAIL check')
    events = lifecycle['events']
    if not events: errors.append('lifecycle events must not be empty')
    else:
        if events[0]['from'] is not None or events[0]['to'] != 'INTAKE': errors.append('first event must start at INTAKE from null')
        for i, event in enumerate(events):
            if event['to'] not in STATES or (event['from'] is not None and event['from'] not in STATES): errors.append(f'invalid state name in event {i}')
            if i and event['from'] != events[i-1]['to']: errors.append(f'discontinuous event chain at event {i}')
        if events[-1]['to'] != lifecycle['state']: errors.append('final event does not match current state')
    return errors

def validate(data, schema):
    Draft202012Validator.check_schema(schema)
    structural = sorted(Draft202012Validator(schema).iter_errors(data), key=lambda e: str(e.path))
    if structural: return [f"schema /{'/'.join(map(str,e.path))}: {e.message}" for e in structural]
    return semantic_errors(data)

def main():
    parser = argparse.ArgumentParser(description='Validate JEIS UTC JSON contract')
    parser.add_argument('contract', type=Path)
    parser.add_argument('--schema', type=Path, default=Path('schemas/task-contract.schema.json'))
    args = parser.parse_args()
    try:
        schema = json.loads(args.schema.read_text(encoding='utf-8'))
        data = json.loads(args.contract.read_text(encoding='utf-8'))
        errors = validate(data, schema)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(json.dumps({'valid':False,'errors':[str(exc)]},indent=2)); return 2
    print(json.dumps({'valid':not errors,'errors':errors},indent=2))
    return 1 if errors else 0

if __name__ == '__main__': sys.exit(main())
