"""Two-phase decision: provisional ARDE proposal, then independent signed review.

Phase 1 accepts literal SUPPORTED evidence for a non-executable PENDING
proposal. Phase 2 is TrustedReviewIntegration + SemanticGate + Controller.
"""
from .arde import ARDEError, SEVERITIES


def evaluate_provisional(contract, candidates):
    if contract['lifecycle']['state'] != 'DECISION':
        raise ARDEError('provisional decision requires DECISION state')
    if contract['evidence']['sufficiency'] != 'READY':
        raise ARDEError('evidence not READY')
    claims = contract['evidence']['claims']
    if not claims or any(c['status'] != 'SUPPORTED' or not c.get('sources') or not c.get('applicability') for c in claims):
        raise ARDEError('provisional decision requires complete SUPPORTED evidence')
    by_id = {c['id']: c for c in claims}
    if len(by_id) != len(claims):
        raise ARDEError('duplicate claim ID')
    if not isinstance(candidates, list) or not candidates:
        raise ARDEError('candidate strategies required')
    ids = [c.get('id') for c in candidates if isinstance(c, dict)]
    if len(ids) != len(candidates) or any(not isinstance(i, str) or not i for i in ids) or len(ids) != len(set(ids)):
        raise ARDEError('invalid or duplicate candidate ID')
    constraints = contract['scope']['constraints']
    hard = {x['rule'] for x in constraints if x['severity'] == 'HARD'}
    soft = {x['rule'] for x in constraints if x['severity'] == 'SOFT'}
    if len(hard | soft) != len(constraints):
        raise ARDEError('duplicate constraints')
    feasible = []
    for candidate in candidates:
        required = candidate.get('required_claims')
        checks = candidate.get('checks')
        risks = candidate.get('risks')
        plan = candidate.get('verification_plan')
        complexity = candidate.get('complexity')
        if (not isinstance(required, list) or not required or len(required) != len(set(required))
            or not set(required).issubset(by_id) or not isinstance(checks, list)
            or not isinstance(risks, list) or not isinstance(plan, list) or not plan
            or any(not isinstance(p, str) or not p.strip() for p in plan)
            or type(complexity) is not int or not 1 <= complexity <= 5):
            raise ARDEError('invalid candidate structure')
        if any(not isinstance(r, dict) or not isinstance(r.get('description'), str)
               or not r['description'].strip() or r.get('severity') not in SEVERITIES for r in risks):
            raise ARDEError('invalid risk')
        if any(not isinstance(x, dict) or set(x) != {'rule','claim_id','result'}
               or x['rule'] not in hard | soft or x['result'] not in ('PASS','FAIL')
               or x['claim_id'] not in required for x in checks):
            raise ARDEError('invalid constraint assertion')
        by_rule = {x['rule']: x for x in checks}
        if len(by_rule) != len(checks):
            raise ARDEError('duplicate constraint assertion')
        if any(rule not in by_rule or by_rule[rule]['result'] != 'PASS' for rule in hard):
            continue
        soft_fail = sum(rule not in by_rule or by_rule[rule]['result'] != 'PASS' for rule in soft)
        risk_values = [SEVERITIES[r['severity']] for r in risks]
        score = (soft_fail, max(risk_values, default=0), sum(risk_values), complexity, candidate['id'])
        feasible.append((score, candidate))
    if not feasible:
        return {'status':'BLOCKED','strategy':None,
                'rationale':'No candidate passes provisional HARD constraints; review cannot be requested.',
                'risks':[]}
    _, best = min(feasible, key=lambda item:item[0])
    return {'status':'PENDING','strategy':best['id'],
            'rationale':'PROVISIONAL ONLY: literal SUPPORTED claims and declared checks; independent signed semantic review required before approval or execution. Verification: ' + '; '.join(best['verification_plan']),
            'risks':[r['severity']+': '+r['description'] for r in best['risks']]}


def propose_provisional(controller, task_id, candidates, *, expected_revision=None, expected_commit=None):
    snapshot = controller.store.read(task_id)
    revision = snapshot['lifecycle']['revision']
    commit = snapshot['context']['source_revision']
    if expected_revision is not None and expected_revision != revision:
        raise ARDEError('stale UTC revision')
    if expected_commit is not None and expected_commit != commit:
        raise ARDEError('repository commit mismatch')
    decision = evaluate_provisional(snapshot, candidates)
    return controller.apply({'task_id':task_id, 'base_revision':revision,
                             'repository_commit':commit,'engine':'ARDE',
                             'changes':{'decision':decision}})
