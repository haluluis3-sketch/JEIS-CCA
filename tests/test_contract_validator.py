import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from contract_validator import validate, semantic_errors

class ContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = json.loads((ROOT/'schemas/task-contract.schema.json').read_text())
        cls.base = json.loads((ROOT/'tests/fixtures/task-contract.example.json').read_text())

    def example(self): return copy.deepcopy(self.base)

    def test_fixture_valid(self): self.assertEqual(validate(self.example(), self.schema), [])

    def test_schema_rejects_missing_objective(self):
        d=self.example(); del d['objective']; self.assertTrue(validate(d,self.schema))

    def test_complete_without_tests_rejected(self):
        d=self.example(); d['lifecycle']['state']='COMPLETE'; d['lifecycle']['events'].append({'from':'CONTEXT','to':'COMPLETE','reason':'premature'})
        self.assertTrue(semantic_errors(d))

    def test_valid_complete(self):
        d=self.example(); d['evidence']['sufficiency']='READY'; d['decision'].update(status='APPROVED',strategy='fix')
        d['execution'].update(status='COMPLETED',authorized=True)
        d['verification'].update(status='PASSED',checks=[{'criterion_id':'AC-1','result':'PASS','evidence_ref':'run-1'}])
        d['lifecycle']['state']='COMPLETE'; d['lifecycle']['events'].append({'from':'CONTEXT','to':'COMPLETE','reason':'validated'})
        self.assertEqual(validate(d,self.schema),[])

    def test_missing_pass_evidence(self):
        d=self.example(); d['verification']['status']='PASSED'; d['verification']['checks'][0]['result']='PASS'
        self.assertTrue(any('without evidence_ref' in e for e in semantic_errors(d)))

    def test_unknown_criterion(self):
        d=self.example(); d['verification']['checks'][0]['criterion_id']='unknown'
        self.assertTrue(any('unknown criterion' in e for e in semantic_errors(d)))

    def test_duplicate_criterion(self):
        d=self.example(); d['objective']['acceptance_criteria'].append(copy.deepcopy(d['objective']['acceptance_criteria'][0]))
        self.assertTrue(any('duplicate acceptance' in e for e in semantic_errors(d)))

    def test_unproven_claim(self):
        d=self.example(); d['evidence']['claims'].append({'id':'C1','statement':'x','status':'VERIFIED','sources':[],'applicability':''})
        self.assertTrue(any('lacks provenance' in e for e in semantic_errors(d)))

    def test_execution_without_authorization(self):
        d=self.example(); d['execution']['status']='IN_PROGRESS'
        self.assertTrue(any('requires READY' in e for e in semantic_errors(d)))

    def test_discontinuous_history(self):
        d=self.example(); d['lifecycle']['events'][1]['from']='RESEARCH'
        self.assertTrue(any('discontinuous' in e for e in semantic_errors(d)))

    def test_failed_without_fail_check(self):
        d=self.example(); d['verification']['status']='FAILED'
        self.assertTrue(any('requires a FAIL' in e for e in semantic_errors(d)))

if __name__ == '__main__': unittest.main()
