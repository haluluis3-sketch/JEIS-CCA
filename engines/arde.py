"""Deterministic ARDE v0.1. Checks are reviewed assertions, not semantic proofs."""
from copy import deepcopy

class ARDEError(ValueError):
    pass

SEVERITIES = {'LOW': 1, 'MEDIUM': 2, 'HIGH': 3, 'CRITICAL': 4}

def evaluate(contract, candidates):
    if contract['evidence']['sufficiency'] != 'READY':
        raise ARDEError('evidence not READY')
    if contract['lifecycle']['state'] != 'DECISION':
        raise ARDEError('lifecycle must be DECISION')
    if not contract['context'].get('source_revision'):
        raise ARDEError('source revision missing')
    claims = {c['id']: c for c in contract['evidence']['claims']}
    if not isinstance(candidates, list) or not candidates:
        raise ARDEError('candidate strategies required')
    ids = [c.get('id') for c in candidates if isinstance(c, dict)]
    if len(ids) != len(candidates) or any(not isinstance(i, str) or not i for i in ids) or len(set(ids)) != len(ids):
        raise ARDEError('candidate IDs must be unique and nonempty')
    constraints = contract['scope']['constraints']
    hard = {x['rule'] for x in constraints if x['severity'] == 'HARD'}
    soft = {x['rule'] for x in constraints if x['severity'] == 'SOFT'}
    if len(hard | soft) != len(constraints):
        raise ARDEError('duplicate constraint rules')
    feasible, rejected = [], []
    for candidate in deepcopy(candidates):
        cid = candidate['id']
        required, checks = candidate.get('required_claims'), candidate.get('checks')
        risks, plan, complexity = candidate.get('risks'), candidate.get('verification_plan'), candidate.get('complexity')
        if (not isinstance(required, list) or not isinstance(checks, list) or
            not isinstance(risks, list) or not isinstance(plan, list) or
            not plan or any(not isinstance(p, str) or not p.strip() for p in plan) or
            type(complexity) is not int or not 1 <= complexity <= 5):
            raise ARDEError(f'{cid}: invalid candidate structure')
        if len(set(required)) != len(required) or any(not isinstance(x, str) for x in required):
            raise ARDEError(f'{cid}: invalid required claims')
        if any(not isinstance(r, dict) or not isinstance(r.get('description'), str) or not r['description'].strip() or r.get('severity') not in SEVERITIES for r in risks):
            raise ARDEError(f'{cid}: invalid risks')
        if any(not isinstance(x, dict) or set(x) != {'rule', 'claim_id', 'result'} or x['result'] not in ('PASS', 'FAIL') or x['rule'] not in hard | soft for x in checks):
            raise ARDEError(f'{cid}: invalid constraint check')
        rules = [x['rule'] for x in checks]
        if len(set(rules)) != len(rules):
            raise ARDEError(f'{cid}: duplicate constraint checks')
        def verified(ref):
            return ref in claims and claims[ref].get('status') == 'VERIFIED'
        if not all(verified(ref) for ref in required):
            rejected.append((cid, 'missing VERIFIED dependency'))
            continue
        by_rule = {x['rule']: x for x in checks}
        if any(rule not in by_rule or by_rule[rule]['result'] != 'PASS' or
               by_rule[rule]['claim_id'] not in required or not verified(by_rule[rule]['claim_id']) for rule in hard):
            rejected.append((cid, 'HARD constraint unproven or failed'))
            continue
        if any(x['result'] == 'PASS' and (x['claim_id'] not in required or not verified(x['claim_id'])) for x in checks):
            rejected.append((cid, 'unverified constraint assertion'))
            continue
        soft_fail = sum(rule not in by_rule or by_rule[rule]['result'] != 'PASS' for rule in soft)
        risk_score = sum(SEVERITIES[r['severity']] for r in risks)
        score = (soft_fail, max((SEVERITIES[r['severity']] for r in risks), default=0), risk_score, complexity, cid)
        feasible.append((score, candidate))
    if not feasible:
        return {'status': 'BLOCKED', 'strategy': None,
                'rationale': 'No candidate satisfies verified dependencies and all HARD constraints.',
                'risks': [f'{cid}: {reason}' for cid, reason in rejected]}
    _, best = min(feasible, key=lambda x: x[0])
    return {'status': 'PENDING', 'strategy': best['id'],
            'rationale': f"Proposed {best['id']}; verified dependencies and HARD checks passed; reviewer approval still required. Verification: " + '; '.join(best['verification_plan']),
            'risks': [f"{r['severity']}: {r['description']}" for r in best['risks']]}
