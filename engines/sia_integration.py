"""Read-only SIA facade over RuntimeController's contract store."""
from .sia import SIAError

class SIAIntegration:
    def __init__(self, controller, provider):
        self.controller = controller
        self.provider = provider

    def investigate(self, task_id, paths):
        snapshot = self.controller.store.read(task_id)
        if snapshot['lifecycle']['state'] not in ('CONTEXT', 'RESEARCH', 'EVIDENCE_GATE'):
            raise SIAError('SIA investigation not allowed in current state')
        result = self.provider.collect(snapshot, paths)
        latest = self.controller.store.read(task_id)
        if latest['lifecycle']['revision'] != result['base_revision'] or latest['context']['source_revision'] != result['repository_commit']:
            raise SIAError('UTC changed during evidence collection')
        return result
