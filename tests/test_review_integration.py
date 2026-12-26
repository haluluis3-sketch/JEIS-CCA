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
from runtime.review_integration import TrustedReviewIntegration
from runtime.contract_store import ContractStore, ConflictError
from runtime.controller import RuntimeController
ROOT=Path(__file__).resolve().parents[1]

class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        subprocess.run(['git','init','-q','--object-format=sha256',str(self.root)],check=True)
        self.raw=b'API_LEVEL=34\n';(self.root/'config.txt').write_bytes(self.raw)
        subprocess.run(['git','-C',str(self.root),'add','config.txt'],check=True)
        subprocess.run(['git','-C',str(self.root),'-c','user.name=Test','-c','user.email=test@example.com','commit','-qm','initial'],check=True)
        self.sha=subprocess.check_output(['git','-C',str(self.root),'rev-parse','HEAD'],text=True).strip()
        self.key=b'X'*32;self.private=Ed25519PrivateKey.generate()
        pub=self.private.public_key().public_bytes(encoding=serialization.Encoding.Raw,format=serialization.PublicFormat.Raw)
        self.engine=TrustedSemanticReviewEngine(self.root,{'reviewer-1':pub},self.key)
        self.store=ContractStore(self.root/'contracts')
        self.controller=RuntimeController(self.store,ROOT/'schemas/task-contract.schema.json',semantic_key=self.key)
        self.data=json.loads((ROOT/'tests/fixtures/task-contract.example.json').read_text())
        self.data['context']['source_revision']=self.sha
        self.data['lifecycle']['state']='DECISION'
        self.data['lifecycle']['events'].append({'from':'CONTEXT','to':'DECISION','reason':'test fixture'})
        self.data['decision']['strategy']='fix'
        self.data['evidence']['sufficiency']='READY'
        statement="Source config.txt contains literal 'API_LEVEL=34'"
        self.data['evidence']['claims']=[{'id':'C1','statement':statement,'status':'SUPPORTED','sources':[f'config.txt@{self.sha}'],'applicability':'target'}]
        self.controller.create(self.data)
        now=int(time.time())
        self.review={'task_id':self.data['task_id'],'source_revision':self.sha,'strategy':'fix','reviewer':'reviewer-1','issued_at':now-1,'expires_at':now+300,'decision':'approve','claims':[{'id':'C1','statement':statement,'path':'config.txt','literal':'API_LEVEL=34','sha256':hashlib.sha256(self.raw).hexdigest(),'assessment':'verified'}]}
        self.bridge=TrustedReviewIntegration(self.controller,self.engine)
    def sign(self,r=None):return self.private.sign(canonical(r or self.review)).hex()
    def test_review_promotes_and_issues(self):
        result=self.bridge.accept(self.data['task_id'],0,self.review,self.sign())
        self.assertEqual(result['contract']['evidence']['claims'][0]['status'],'VERIFIED')
        approved=self.controller.approve(self.data['task_id'],1,authorized=True,certificate=result['certificate'],signature=result['signature'])
        self.assertEqual(approved['decision']['status'],'APPROVED')
    def test_stale_revision_rejected(self):
        with self.assertRaises(ConflictError):self.bridge.accept(self.data['task_id'],1,self.review,self.sign())
    def test_untrusted_review_no_write(self):
        r=copy.deepcopy(self.review);r['reviewer']='outsider'
        with self.assertRaises(ReviewRejected):self.bridge.accept(self.data['task_id'],0,r,self.sign(r))
        self.assertEqual(self.store.read(self.data['task_id'])['lifecycle']['revision'],0)
    def test_wrong_issuer_key(self):
        wrong=TrustedSemanticReviewEngine(self.root,self.engine.trusted_reviewers,b'Z'*32)
        with self.assertRaises(ReviewRejected):TrustedReviewIntegration(self.controller,wrong)
