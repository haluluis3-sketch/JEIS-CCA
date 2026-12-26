"""ARDE proposal submission via guarded RuntimeController; no direct UTC writes."""
from .arde import evaluate, ARDEError


def propose_arde(controller, task_id, candidates, *, expected_revision=None, expected_commit=None):
    snapshot = controller.store.read(task_id)
    revision = snapshot['lifecycle']['revision']
    commit = snapshot['context']['source_revision']
    if expected_revision is not None and expected_revision != revision:
        raise ARDEError('stale UTC revision')
    if expected_commit is not None and expected_commit != commit:
        raise ARDEError('repository commit mismatch')
    decision = evaluate(snapshot, candidates)
    return controller.apply({'task_id': task_id, 'base_revision': revision,
                             'repository_commit': commit, 'engine': 'ARDE',
                             'changes': {'decision': decision}})
