import copy
import unittest
from engines.sia_integration import SIAIntegration
from engines.sia import SIAError

class Store:
    def __init__(self):
        self.data = {'task_id': 'T1', 'context': {'source_revision': 'a'*64}, 'lifecycle': {'revision': 0, 'state': 'RESEARCH'}}
    def read(self, task_id):
        assert task_id == 'T1'
        return copy.deepcopy(self.data)

class Controller:
    def __init__(self): self.store = Store()

class Provider:
    def collect(self, contract, paths):
        return {'task_id': contract['task_id'], 'base_revision': contract['lifecycle']['revision'], 'repository_commit': contract['context']['source_revision'], 'engine': 'SIA', 'candidates': []}

class IntegrationTests(unittest.TestCase):
    def test_read_only(self):
        c = Controller(); before = copy.deepcopy(c.store.data)
        result = SIAIntegration(c, Provider()).investigate('T1', ['source.py'])
        self.assertEqual(result['engine'], 'SIA')
        self.assertEqual(c.store.data, before)

    def test_invalid_state(self):
        c = Controller(); c.store.data['lifecycle']['state'] = 'EXECUTION'
        with self.assertRaises(SIAError): SIAIntegration(c, Provider()).investigate('T1', [])

    def test_concurrent_update(self):
        c = Controller()
        class RacingProvider(Provider):
            def collect(self, contract, paths):
                c.store.data['lifecycle']['revision'] += 1
                return super().collect(contract, paths)
        with self.assertRaises(SIAError): SIAIntegration(c, RacingProvider()).investigate('T1', [])
