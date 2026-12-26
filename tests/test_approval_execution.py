"""Signed reviewer to UTC execution integration with failure injection."""
import copy
import hashlib
import json
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from runtime.trusted_reviewer import TrustedSemanticReviewEngine, canonical, ReviewRejected
from runtime.approval_execution import ApprovalExecution, ReplayRejected
from runtime.contract_store import ContractStore
from runtime.controller import RuntimeController

ROOT=Path(__file__).resolve().parents[1]

class ApprovalTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        subprocess.run(['git','init','-q','--object-format=sha256',str(self.root)],check=True)
        raw=b'API_LEVEL=34\n'; (self.root/'config.txt').write_bytes(raw)
        subprocess.run(['git','-C',str(self.root),'add','config.txt'],check=True)
        subprocess.run(['git','-C',str(self.root),'-c','user.name=Test','-c','user.email=test@example.com','commit','-qm','fixture'],check=True)
        sha=subprocess.check_output(['git','-C',str(self.root),'rev-parse','HEAD'],text=True).strip()
        key=b'X'*32
        self.private=Ed25519PrivateKey.generate()
        public=self.private.public_key().public_bytes(encoding=serialization.Encoding.Raw,format=serialization.PublicFormat.Raw)
        engine=TrustedSemanticReviewEngine(self.root,{'reviewer-1':public},key)
        self.store=ContractStore(self.root/'contracts')
        controller=RuntimeController(self.store,ROOT/'schemas/task-contract.schema.json',semantic_key=key)
        data=json.loads((ROOT/'tests/fixtures/task-contract.example.json').read_text())
        data['context']['source_revision']=sha
        data['lifecycle']['state']='DECISION'
        data['lifecycle']['events'].append({'from':'CONTEXT','to':'DECISION','reason':'test fixture'})
        data['decision']['strategy']='fix'
        data['decision']['status']='PENDING'
        data['evidence']['sufficiency']='READY'
        statement="Source config.txt contains literal 'API_LEVEL=34'"
        data['evidence']['claims']=[{'id':'C1','statement':statement,'status':'SUPPORTED','sources':[f'config.txt@{sha}'],'applicability':'target'}]
        controller.create(data); self.task=data['task_id']
        now=int(time.time())
        self.review={'task_id':self.task,'source_revision':sha,'strategy':'fix','reviewer':'reviewer-1',
                     'issued_at':now-1,'expires_at':now+300,'decision':'approve',
                     'claims':[{'id':'C1','statement':statement,'path':'config.txt','literal':'API_LEVEL=34',
                                'sha256':hashlib.sha256(raw).hexdigest(),'assessment':'verified'}]}
        self.service=ApprovalExecution(controller,engine,self.root/'replay.sqlite')
        self.controller=controller; self.engine=engine

    def sign(self, review):
        return self.private.sign(canonical(review)).hex()

    def unchanged(self):
        self.assertEqual(self.store.read(self.task)['lifecycle']['revision'],0)

    def test_approved_execution_and_durable_replay_rejection(self):
        signature=self.sign(self.review)
        result=self.service.execute(self.task,0,self.review,signature)
        self.assertEqual(result['lifecycle']['state'],'EXECUTION')
        self.assertEqual(result['decision']['status'],'APPROVED')
        self.assertTrue(result['execution']['authorized'])
        reopened=ApprovalExecution(self.controller,self.engine,self.root/'replay.sqlite')
        with self.assertRaises(ReplayRejected): reopened.execute(self.task,0,self.review,signature)

    def test_untrusted_reviewer(self):
        r=copy.deepcopy(self.review); r['reviewer']='outsider'
        with self.assertRaises(ReviewRejected): self.service.execute(self.task,0,r,self.sign(r))
        self.unchanged()

    def test_forged_signature(self):
        with self.assertRaises(ReviewRejected): self.service.execute(self.task,0,self.review,'00'*64)
        self.unchanged()

    def test_expired_review(self):
        r=copy.deepcopy(self.review); r['issued_at']-=3600; r['expires_at']-=3600
        with self.assertRaises(ReviewRejected): self.service.execute(self.task,0,r,self.sign(r))
        self.unchanged()

    def test_wrong_commit(self):
        r=copy.deepcopy(self.review); r['source_revision']='0'*64
        with self.assertRaises(ReviewRejected): self.service.execute(self.task,0,r,self.sign(r))
        self.unchanged()

    def test_wrong_strategy(self):
        r=copy.deepcopy(self.review); r['strategy']='other'
        with self.assertRaises(ReviewRejected): self.service.execute(self.task,0,r,self.sign(r))
        self.unchanged()

    def test_tampered_source_hash(self):
        r=copy.deepcopy(self.review); r['claims'][0]['sha256']='0'*64
        with self.assertRaises(ReviewRejected): self.service.execute(self.task,0,r,self.sign(r))
        self.unchanged()

if __name__=='__main__': unittest.main()
