"""Real Git SHA-256 -> SIA -> EVE -> provisional ARDE -> signed review -> execution."""
import hashlib
import json
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from engines.sia import ReadOnlySIA
from engines.sia_integration import SIAIntegration
from engines.eve import EvidenceValidator
from engines.eve_integration import EVEIntegration
from engines.arde import ARDEError
from engines.arde_two_phase import propose_provisional, evaluate_provisional
from runtime.trusted_reviewer import TrustedSemanticReviewEngine, canonical, ReviewRejected
from runtime.approval_execution import ApprovalExecution, ReplayRejected
from runtime.controller import RuntimeController, PolicyError
from runtime.contract_store import ContractStore

ROOT=Path(__file__).resolve().parents[1]

class TwoPhaseE2E(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.repo=self.root/'source'; self.repo.mkdir()
        subprocess.run(['git','init','-q','--object-format=sha256',str(self.repo)],check=True)
        raw=b'API_LEVEL=34\n'; (self.repo/'config.txt').write_bytes(raw)
        subprocess.run(['git','-C',str(self.repo),'add','config.txt'],check=True)
        subprocess.run(['git','-C',str(self.repo),'-c','user.name=Test','-c','user.email=test@example.com','commit','-qm','initial'],check=True)
        self.sha=subprocess.check_output(['git','-C',str(self.repo),'rev-parse','HEAD'],text=True).strip()
        key=b'X'*32
        self.private=Ed25519PrivateKey.generate()
        public=self.private.public_key().public_bytes(encoding=serialization.Encoding.Raw,format=serialization.PublicFormat.Raw)
        engine=TrustedSemanticReviewEngine(self.repo,{'reviewer-1':public},key)
        self.controller=RuntimeController(ContractStore(self.root/'contracts'),ROOT/'schemas/task-contract.schema.json',semantic_key=key)
        data=json.loads((ROOT/'tests/fixtures/task-contract.example.json').read_text())
        data['context']['source_revision']=self.sha
        self.controller.create(data); self.task=data['task_id']
        self.sia=SIAIntegration(self.controller,ReadOnlySIA(self.repo))
        self.eve=EVEIntegration(self.controller,EvidenceValidator(self.repo))
        self.service=ApprovalExecution(self.controller,engine,self.root/'ledger.sqlite')
        self.engine=engine; self.raw=raw

    def state(self): return self.controller.store.read(self.task)
    def transition(self,target):
        return self.controller.transition(self.task,self.state()['lifecycle']['revision'],target,'two phase test')
    def candidate(self):
        return {'id':'fix','required_claims':['C1'],'checks':[],
                'risks':[{'description':'regression','severity':'LOW'}],
                'verification_plan':['run regression tests'],'complexity':1}
    def prepare(self):
        self.transition('EVIDENCE_GATE')
        result=self.sia.investigate(self.task,['config.txt'])
        self.eve.validate_and_apply(self.task,result,[{'id':'C1','path':'config.txt','literal':'API_LEVEL=34'}])
        self.transition('DECISION')
        self.assertEqual(self.state()['evidence']['claims'][0]['status'],'SUPPORTED')
    def provisional(self): return propose_provisional(self.controller,self.task,[self.candidate()])
    def review(self):
        claim=self.state()['evidence']['claims'][0]
        now=int(time.time())
        return {'task_id':self.task,'source_revision':self.sha,'strategy':'fix','reviewer':'reviewer-1',
                'issued_at':now-1,'expires_at':now+300,'decision':'approve',
                'claims':[{'id':'C1','statement':claim['statement'],'path':'config.txt',
                           'literal':'API_LEVEL=34','sha256':hashlib.sha256(self.raw).hexdigest(),
                           'assessment':'verified'}]}
    def sign(self,review): return self.private.sign(canonical(review)).hex()

    def test_full_e2e_and_replay(self):
        self.prepare(); pending=self.provisional()
        self.assertEqual(pending['decision']['status'],'PENDING')
        self.assertEqual(pending['evidence']['claims'][0]['status'],'SUPPORTED')
        with self.assertRaises(PolicyError):
            self.controller.approve(self.task,pending['lifecycle']['revision'],authorized=True)
        review=self.review(); signature=self.sign(review)
        result=self.service.execute(self.task,pending['lifecycle']['revision'],review,signature)
        self.assertEqual(result['lifecycle']['state'],'EXECUTION')
        self.assertEqual(result['decision']['status'],'APPROVED')
        self.assertEqual(result['evidence']['claims'][0]['status'],'VERIFIED')
        self.assertTrue(result['execution']['authorized'])
        with self.assertRaises(ReplayRejected):
            ApprovalExecution(self.controller,self.engine,self.root/'ledger.sqlite').execute(self.task,pending['lifecycle']['revision'],review,signature)

    def test_no_review_blocks_execution(self):
        self.prepare(); pending=self.provisional()
        with self.assertRaises(PolicyError):
            self.controller.transition(self.task,pending['lifecycle']['revision'],'EXECUTION','no review',authorized=True)
        self.assertEqual(self.state()['lifecycle']['state'],'DECISION')

    def test_forged_review_no_mutation(self):
        self.prepare(); self.provisional(); before=self.state()
        review=self.review()
        with self.assertRaises(ReviewRejected):
            self.service.execute(self.task,before['lifecycle']['revision'],review,'00'*64)
        self.assertEqual(self.state(),before)

    def test_provisional_hard_constraint_failure(self):
        self.prepare(); snapshot=self.state()
        snapshot['scope']['constraints']=[{'rule':'no breaking API','severity':'HARD'}]
        result=evaluate_provisional(snapshot,[self.candidate()])
        self.assertEqual(result['status'],'BLOCKED')
        self.assertEqual(self.state()['lifecycle']['state'],'DECISION')

    def test_provisional_rejects_stale_commit(self):
        self.prepare(); before=self.state()
        with self.assertRaises(ARDEError):
            propose_provisional(self.controller,self.task,[self.candidate()],expected_commit='0'*64)
        self.assertEqual(self.state(),before)

    def test_review_wrong_strategy_no_mutation(self):
        self.prepare(); self.provisional(); before=self.state()
        review=self.review(); review['strategy']='other'
        with self.assertRaises(ReviewRejected):
            self.service.execute(self.task,before['lifecycle']['revision'],review,self.sign(review))
        self.assertEqual(self.state(),before)

if __name__=='__main__': unittest.main()
