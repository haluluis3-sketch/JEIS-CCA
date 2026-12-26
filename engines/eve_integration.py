"""Apply EVE verdict through RuntimeController with revision and state gates."""
from .eve import EVEError

class EVEIntegration:
    def __init__(self, controller, validator):
        self.controller=controller
        self.validator=validator

    def validate_and_apply(self, task_id, sia_result, requirements):
        snapshot=self.controller.store.read(task_id)
        if snapshot['lifecycle']['state']!='EVIDENCE_GATE':
            raise EVEError('EVE requires EVIDENCE_GATE')
        if sia_result.get('task_id')!=task_id or sia_result.get('base_revision')!=snapshot['lifecycle']['revision'] or sia_result.get('repository_commit')!=snapshot['context']['source_revision']:
            raise EVEError('stale or unrelated SIA result')
        verdict=self.validator.evaluate(sia_result,requirements)
        proposal={k:verdict[k] for k in ('task_id','base_revision','repository_commit','engine','changes')}
        updated=self.controller.apply(proposal)
        return {'contract':updated,'contradictions':verdict['contradictions']}
