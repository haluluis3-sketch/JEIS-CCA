"""Runtime integration and fail-closed injection tests (real Git SHA-256)."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from engines.sia import ReadOnlySIA
from engines.sia_integration import SIAIntegration
from engines.eve import EvidenceValidator, EVEError
from engines.eve_integration import EVEIntegration
from engines.arde_integration import propose_arde
from runtime.contract_store import ContractStore, ConflictError
from runtime.controller import RuntimeController

ROOT = Path(__file__).resolve().parents[1]

class RuntimeE2E(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        base = Path(tmp.name); self.repo = base/'git'; self.repo.mkdir()
        subprocess.run(['git','init','-q','--object-format=sha256',str(self.repo)],check=True)
        (self.repo/'config.txt').write_text('API_LEVEL=34\n')
        self.git('add','config.txt')
        self.git('-c','user.name=Test','-c','user.email=test@example.com','commit','-qm','fixture')
        self.ctrl = RuntimeController(ContractStore(base/'utc'),ROOT/'schemas/task-contract.schema.json')
        contract = json.loads((ROOT/'tests/fixtures/task-contract.example.json').read_text())
        contract['context']['source_revision'] = self.git('rev-parse','HEAD')
        self.ctrl.create(contract); self.task = contract['task_id']
        self.sia = SIAIntegration(self.ctrl,ReadOnlySIA(self.repo))
        self.eve = EVEIntegration(self.ctrl,EvidenceValidator(self.repo))
        self.req = [{'id':'C1','path':'config.txt','literal':'API_LEVEL=34'}]

    def git(self,*args):
        return subprocess.check_output(['git','-C',str(self.repo),*args]).decode().strip()

    def collect(self):
        return self.sia.investigate(self.task,['config.txt'])

    def transition(self,state):
        c=self.ctrl.store.read(self.task)
        return self.ctrl.transition(self.task,c['lifecycle']['revision'],state,'integration test')

    def test_literal_ready_still_blocks_arde(self):
        self.transition('EVIDENCE_GATE')
        result=self.eve.validate_and_apply(self.task,self.collect(),self.req)['contract']
        self.assertEqual(result['evidence']['sufficiency'],'READY')
        self.assertNotEqual(result['evidence']['claims'][0]['status'],'VERIFIED')
        self.transition('DECISION')
        strategy={'id':'candidate','required_claims':['C1'],'checks':[], 'risks':[],
                  'verification_plan':['regression test'],'complexity':1}
        updated=propose_arde(self.ctrl,self.task,[strategy])
        self.assertEqual(updated['decision']['status'],'BLOCKED')
        self.assertNotEqual(updated['decision']['status'],'APPROVED')

    def test_tampered_content_no_write(self):
        self.transition('EVIDENCE_GATE'); result=self.collect()
        result['candidates'][0]['content']='FORGED'
        before=self.ctrl.store.read(self.task)
        with self.assertRaises(EVEError):
            self.eve.validate_and_apply(self.task,result,self.req)
        self.assertEqual(before,self.ctrl.store.read(self.task))

    def test_stale_revision_no_write(self):
        old=self.collect(); self.transition('EVIDENCE_GATE')
        before=self.ctrl.store.read(self.task)
        with self.assertRaises(EVEError):
            self.eve.validate_and_apply(self.task,old,self.req)
        self.assertEqual(before,self.ctrl.store.read(self.task))

    def test_wrong_commit_no_write(self):
        self.transition('EVIDENCE_GATE'); result=self.collect()
        result['repository_commit']='0'*64
        before=self.ctrl.store.read(self.task)
        with self.assertRaises(EVEError):
            self.eve.validate_and_apply(self.task,result,self.req)
        self.assertEqual(before,self.ctrl.store.read(self.task))

    def test_contradiction_investigate(self):
        self.transition('EVIDENCE_GATE')
        req=[dict(self.req[0],proposition='API',polarity='supports'),
             dict(self.req[0],id='C2',proposition='API',polarity='refutes')]
        result=self.eve.validate_and_apply(self.task,self.collect(),req)
        self.assertEqual(result['contract']['evidence']['sufficiency'],'INVESTIGATE')
        self.assertTrue(result['contradictions'])

    def test_optimistic_lock_rejects_stale(self):
        self.transition('EVIDENCE_GATE'); before=self.ctrl.store.read(self.task)
        with self.assertRaises(ConflictError):
            self.ctrl.transition(self.task,0,'DECISION','stale')
        self.assertEqual(before,self.ctrl.store.read(self.task))

    def test_sia_pinned_and_read_only(self):
        before=self.ctrl.store.read(self.task)
        (self.repo/'config.txt').write_text('API_LEVEL=99\n')
        result=self.collect()
        self.assertIn('API_LEVEL=34',result['candidates'][0]['content'])
        self.assertEqual(before,self.ctrl.store.read(self.task))

if __name__=='__main__': unittest.main()
