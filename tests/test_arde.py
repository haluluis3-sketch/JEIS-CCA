"""ARDE deterministic policy tests against real UTC controller."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from engines.arde import evaluate, ARDEError
from engines.arde_integration import propose_arde
from runtime.controller import RuntimeController
from runtime.contract_store import ContractStore

ROOT = Path(__file__).resolve().parents[1]

def contract():
    c = json.loads((ROOT/'tests/fixtures/task-contract.example.json').read_text())
    c['context']['source_revision'] = 'a'*64
    c['lifecycle']['state'] = 'DECISION'
    c['lifecycle']['events'].extend([{'from':'CONTEXT','to':'EVIDENCE_GATE','reason':'collect'}, {'from':'EVIDENCE_GATE','to':'DECISION','reason':'review'}])
    c['evidence'] = {'sufficiency':'READY','claims':[{'id':'C1','statement':'safe','status':'VERIFIED','sources':['SRC1'],'applicability':'repository'}]}
    c['scope']['constraints'] = [{'rule':'no breaking API','severity':'HARD'}, {'rule':'prefer minimal change','severity':'SOFT'}]
    return c

def candidate(name='s1', severity='LOW'):
    return {'id':name,'required_claims':['C1'], 'checks':[{'rule':'no breaking API','claim_id':'C1','result':'PASS'}, {'rule':'prefer minimal change','claim_id':'C1','result':'PASS'}], 'risks':[{'description':'regression','severity':severity}], 'verification_plan':['run compatibility tests'], 'complexity':2}

class ARDETests(unittest.TestCase):
    def test_pending_only(self): self.assertEqual(evaluate(contract(),[candidate()])['status'],'PENDING')
    def test_missing_hard_blocks(self):
        x=candidate(); x['checks']=[]
        self.assertEqual(evaluate(contract(),[x])['status'],'BLOCKED')
    def test_failed_hard_blocks(self):
        x=candidate(); x['checks'][0]['result']='FAIL'
        self.assertEqual(evaluate(contract(),[x])['status'],'BLOCKED')
    def test_unverified_blocks(self):
        c=contract(); c['evidence']['claims'][0]['status']='SUPPORTED'
        self.assertEqual(evaluate(c,[candidate()])['status'],'BLOCKED')
    def test_risk_selection(self): self.assertEqual(evaluate(contract(),[candidate('high','HIGH'),candidate('low')])['strategy'],'low')
    def test_deterministic_tie(self): self.assertEqual(evaluate(contract(),[candidate('z'),candidate('a')])['strategy'],'a')
    def test_not_ready(self):
        c=contract(); c['evidence']['sufficiency']='INVESTIGATE'
        with self.assertRaises(ARDEError): evaluate(c,[candidate()])
    def test_wrong_state(self):
        c=contract(); c['lifecycle']['state']='RESEARCH'
        with self.assertRaises(ARDEError): evaluate(c,[candidate()])
    def test_duplicate(self):
        with self.assertRaises(ARDEError): evaluate(contract(),[candidate(),candidate()])
    def test_no_mutation(self):
        c=contract(); x=candidate(); before=copy.deepcopy((c,x))
        evaluate(c,[x]); self.assertEqual((c,x),before)
    def test_utc_integration_and_stale(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctrl=RuntimeController(ContractStore(tmp),ROOT/'schemas/task-contract.schema.json')
            c=contract(); ctrl.create(c)
            updated=propose_arde(ctrl,c['task_id'],[candidate()],expected_revision=0,expected_commit='a'*64)
            self.assertEqual(updated['lifecycle']['revision'],1)
            self.assertEqual(updated['decision']['status'],'PENDING')
            with self.assertRaises(ARDEError): propose_arde(ctrl,c['task_id'],[candidate()],expected_revision=0)
            with self.assertRaises(ARDEError): propose_arde(ctrl,c['task_id'],[candidate()],expected_commit='b'*64)

if __name__=='__main__': unittest.main()
