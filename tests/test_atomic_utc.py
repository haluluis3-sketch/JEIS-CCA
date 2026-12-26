"""End-to-end atomic UTC review, crash recovery, replay and failure injection."""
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
from runtime.atomic_utc import AtomicUTCStore, ReplayRejected, InjectedFailure
from runtime.controller import RuntimeController, PolicyError
from runtime.contract_store import ConflictError

ROOT=Path(__file__).resolve().parents[1]

class AtomicE2E(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name); self.repo=self.root/'source'; self.repo.mkdir()
        subprocess.run(['git','init','-q','--object-format=sha256',str(self.repo)],check=True)
        self.raw=b'API_LEVEL=34\n'; (self.repo/'config.txt').write_bytes(self.raw)
        subprocess.run(['git','-C',str(self.repo),'add','config.txt'],check=True)
        subprocess.run(['git','-C',str(self.repo),'-c','user.name=Test','-c','user.email=test@example.com','commit','-qm','initial'],check=True)
        self.sha=subprocess.check_output(['git','-C',str(self.repo),'rev-parse','HEAD'],text=True).strip()
        key=b'X'*32; self.private=Ed25519PrivateKey.generate()
        public=self.private.public_key().public_bytes(encoding=serialization.Encoding.Raw,format=serialization.PublicFormat.Raw)
        self.engine=TrustedSemanticReviewEngine(self.repo,{'reviewer-1':public},key)
        self.atomic=AtomicUTCStore(self.root/'utc.sqlite')
        self.controller=RuntimeController(self.atomic,ROOT/'schemas/task-contract.schema.json',semantic_key=key)
        data=json.loads((ROOT/'tests/fixtures/task-contract.example.json').read_text())
        data['context']['source_revision']=self.sha
        self.controller.create(data); self.task=data['task_id']
        self.sia=SIAIntegration(self.controller,ReadOnlySIA(self.repo))
        self.eve=EVEIntegration(self.controller,EvidenceValidator(self.repo))

    def state(self): return self.controller.store.read(self.task)
    def transition(self,target):
        return self.controller.transition(self.task,self.state()['lifecycle']['revision'],target,'atomic test')
    def candidate(self):
        return {'id':'fix','required_claims':['C1'],'checks':[],
                'risks':[{'description':'regression','severity':'LOW'}],
                'verification_plan':['run regression tests'],'complexity':1}
    def prepare(self):
        self.transition('EVIDENCE_GATE')
        sia=self.sia.investigate(self.task,['config.txt'])
        self.eve.validate_and_apply(self.task,sia,[{'id':'C1','path':'config.txt','literal':'API_LEVEL=34'}])
        self.transition('DECISION')
        self.assertEqual(self.state()['evidence']['claims'][0]['status'],'SUPPORTED')
    def provisional(self): return propose_provisional(self.controller,self.task,[self.candidate()])
    def review(self):
        claim=self.state()['evidence']['claims'][0]; now=int(time.time())
        return {'task_id':self.task,'source_revision':self.sha,'strategy':'fix','reviewer':'reviewer-1',
                'issued_at':now-1,'expires_at':now+300,'decision':'approve',
                'claims':[{'id':'C1','statement':claim['statement'],'path':'config.txt',
                           'literal':'API_LEVEL=34','sha256':hashlib.sha256(self.raw).hexdigest(),
                           'assessment':'verified'}]}
    def sign(self,review): return self.private.sign(canonical(review)).hex()
    def execute(self,revision,review,signature,request_id,inject=None):
        return self.atomic.approve_and_execute(self.controller,self.engine,self.task,revision,review,signature,request_id,inject=inject)

    def test_full_e2e_and_idempotency(self):
        self.prepare(); pending=self.provisional()
        self.assertEqual(pending['decision']['status'],'PENDING')
        with self.assertRaises(PolicyError):
            self.controller.approve(self.task,pending['lifecycle']['revision'],authorized=True)
        review=self.review(); sig=self.sign(review); revision=pending['lifecycle']['revision']
        result=self.execute(revision,review,sig,'request-1')
        self.assertEqual(result['lifecycle']['state'],'EXECUTION')
        self.assertEqual(result['decision']['status'],'APPROVED')
        self.assertEqual(result['evidence']['claims'][0]['status'],'VERIFIED')
        self.assertTrue(result['execution']['authorized'])
        self.assertEqual(self.execute(revision,review,sig,'request-1'),result)
        with self.assertRaises(ReplayRejected): self.execute(revision,review,sig,'request-2')

    def test_crash_before_commit_rolls_back(self):
        self.prepare(); pending=self.provisional(); before=self.state()
        review=self.review(); sig=self.sign(review); revision=pending['lifecycle']['revision']
        with self.assertRaises(InjectedFailure):
            self.execute(revision,review,sig,'crash-before',inject='before_commit')
        self.assertEqual(self.state(),before)
        self.assertEqual(self.execute(revision,review,sig,'crash-before')['lifecycle']['state'],'EXECUTION')

    def test_lost_response_after_commit_recovers(self):
        self.prepare(); pending=self.provisional()
        review=self.review(); sig=self.sign(review); revision=pending['lifecycle']['revision']
        with self.assertRaises(InjectedFailure):
            self.execute(revision,review,sig,'lost-response',inject='after_commit')
        reopened=AtomicUTCStore(self.root/'utc.sqlite')
        result=reopened.approve_and_execute(self.controller,self.engine,self.task,revision,review,sig,'lost-response')
        self.assertEqual(result['lifecycle']['state'],'EXECUTION')
        self.assertEqual(reopened.read(self.task)['lifecycle']['revision'],result['lifecycle']['revision'])

    def test_idempotency_key_collision_rejected(self):
        self.prepare(); pending=self.provisional()
        review=self.review(); sig=self.sign(review); revision=pending['lifecycle']['revision']
        self.execute(revision,review,sig,'stable-key')
        other=dict(review,strategy='other')
        with self.assertRaises(ReplayRejected): self.execute(revision,other,self.sign(other),'stable-key')

    def test_stale_revision_does_not_consume_review(self):
        self.prepare(); pending=self.provisional(); before=self.state()
        review=self.review(); sig=self.sign(review)
        with self.assertRaises(ConflictError): self.execute(0,review,sig,'stale')
        self.assertEqual(self.state(),before)
        self.assertEqual(self.execute(pending['lifecycle']['revision'],review,sig,'stale')['lifecycle']['state'],'EXECUTION')

    def test_forged_review_no_mutation(self):
        self.prepare(); self.provisional(); before=self.state()
        with self.assertRaises(ReviewRejected):
            self.execute(before['lifecycle']['revision'],self.review(),'00'*64,'forged')
        self.assertEqual(self.state(),before)

    def test_no_review_blocks_execution(self):
        self.prepare(); pending=self.provisional()
        with self.assertRaises(PolicyError):
            self.controller.transition(self.task,pending['lifecycle']['revision'],'EXECUTION','no review',authorized=True)
        self.assertEqual(self.state()['lifecycle']['state'],'DECISION')

    def test_provisional_hard_constraint_failure(self):
        self.prepare(); snapshot=self.state()
        snapshot['scope']['constraints']=[{'rule':'no breaking API','severity':'HARD'}]
        self.assertEqual(evaluate_provisional(snapshot,[self.candidate()])['status'],'BLOCKED')

    def test_provisional_rejects_stale_commit(self):
        self.prepare(); before=self.state()
        with self.assertRaises(ARDEError):
            propose_provisional(self.controller,self.task,[self.candidate()],expected_commit='0'*64)
        self.assertEqual(self.state(),before)

    def test_review_wrong_strategy_no_mutation(self):
        self.prepare(); self.provisional(); before=self.state()
        review=self.review(); review['strategy']='other'
        with self.assertRaises(ReviewRejected):
            self.execute(before['lifecycle']['revision'],review,self.sign(review),'wrong-strategy')
        self.assertEqual(self.state(),before)

if __name__=='__main__': unittest.main()
