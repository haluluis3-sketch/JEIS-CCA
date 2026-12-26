import copy
import json
import tempfile
import unittest
from pathlib import Path
from runtime.contract_store import ContractStore, ConflictError
from runtime.controller import RuntimeController, PolicyError

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / 'schemas/task-contract.schema.json'
FIXTURE = ROOT / 'tests/fixtures/task-contract.example.json'

class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = ContractStore(self.temp.name)
        self.controller = RuntimeController(self.store, SCHEMA)
        self.data = json.loads(FIXTURE.read_text())
        self.data['context']['source_revision'] = 'a'*64
        self.controller.create(self.data)

    def proposal(self, engine, changes, revision=0, commit=None):
        return {'task_id': self.data['task_id'], 'base_revision': revision,
                'repository_commit': commit or 'a'*64, 'engine': engine, 'changes': changes}

    def test_create_read(self):
        self.assertEqual(self.store.read(self.data['task_id'])['lifecycle']['revision'], 0)

    def test_stale_revision(self):
        self.controller.apply(self.proposal('DCI', {'context': self.data['context']}))
        with self.assertRaises(ConflictError):
            self.controller.apply(self.proposal('DCI', {'context': self.data['context']}))

    def test_wrong_repository_revision(self):
        with self.assertRaises(ConflictError):
            self.controller.apply(self.proposal('DCI', {'context': self.data['context']}, commit='b'*64))

    def test_unauthorized_field(self):
        with self.assertRaises(PolicyError):
            self.controller.apply(self.proposal('EVE', {'decision': self.data['decision']}))

    def test_sia_cannot_mutate(self):
        with self.assertRaises(PolicyError):
            self.controller.apply(self.proposal('SIA', {'evidence': self.data['evidence']}))

    def test_dci_cannot_silently_rebase_commit(self):
        ctx = copy.deepcopy(self.data['context']); ctx['source_revision'] = 'b'*64
        with self.assertRaises(PolicyError):
            self.controller.apply(self.proposal('DCI', {'context': ctx}))

    def test_arde_requires_evidence(self):
        with self.assertRaises(PolicyError):
            self.controller.apply(self.proposal('ARDE', {'decision': self.data['decision']}))

    def test_arde_cannot_self_approve(self):
        ev = copy.deepcopy(self.data['evidence']); ev['sufficiency'] = 'READY'
        self.controller.apply(self.proposal('EVE', {'evidence': ev}))
        dec = copy.deepcopy(self.data['decision']); dec.update(status='APPROVED', strategy='fix')
        with self.assertRaises(PolicyError):
            self.controller.apply(self.proposal('ARDE', {'decision': dec}, revision=1))

    def test_illegal_transition(self):
        with self.assertRaises(PolicyError):
            self.controller.transition(self.data['task_id'], 0, 'COMPLETE', 'skip all')

    def test_execution_requires_approval(self):
        with self.assertRaises(PolicyError):
            self.controller.transition(self.data['task_id'], 0, 'EXECUTION', 'premature', authorized=True)

    def test_valid_transition(self):
        result = self.controller.transition(self.data['task_id'], 0, 'RESEARCH', 'missing evidence')
        self.assertEqual(result['lifecycle']['revision'], 1)
        self.assertEqual(result['lifecycle']['state'], 'RESEARCH')

    def test_invalid_proposal_preserves_state(self):
        before = self.store.read(self.data['task_id'])
        with self.assertRaises(PolicyError):
            self.controller.apply(self.proposal('EVE', {'evidence': {'claims': [], 'sufficiency': 'BOGUS'}}))
        self.assertEqual(self.store.read(self.data['task_id']), before)

if __name__ == '__main__': unittest.main()
