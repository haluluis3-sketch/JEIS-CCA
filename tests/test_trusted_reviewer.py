import copy
import hashlib
import hmac
import subprocess
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from runtime.trusted_reviewer import TrustedSemanticReviewEngine, ReviewRejected, canonical

class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        subprocess.run(['git','init','-q','--object-format=sha256',str(self.root)],check=True)
        self.raw=b'API_LEVEL=34\n';(self.root/'config.txt').write_bytes(self.raw)
        subprocess.run(['git','-C',str(self.root),'add','config.txt'],check=True)
        subprocess.run(['git','-C',str(self.root),'-c','user.name=Test','-c','user.email=test@example.com','commit','-qm','initial'],check=True)
        self.sha=subprocess.check_output(['git','-C',str(self.root),'rev-parse','HEAD'],text=True).strip()
        self.private=Ed25519PrivateKey.generate()
        public=self.private.public_key().public_bytes(encoding=serialization.Encoding.Raw,format=serialization.PublicFormat.Raw)
        self.key=b'X'*32
        self.engine=TrustedSemanticReviewEngine(self.root,{'reviewer-1':public},self.key)
        statement="Source config.txt contains literal 'API_LEVEL=34'"
        self.contract={'task_id':'T1','context':{'source_revision':self.sha},'decision':{'strategy':'fix'},'evidence':{'sufficiency':'READY','claims':[{'id':'C1','statement':statement,'status':'SUPPORTED','sources':[f'config.txt@{self.sha}'],'applicability':'target'}]}}
        self.review={'task_id':'T1','source_revision':self.sha,'strategy':'fix','reviewer':'reviewer-1','issued_at':1000,'expires_at':1300,'decision':'approve','claims':[{'id':'C1','statement':statement,'path':'config.txt','literal':'API_LEVEL=34','sha256':hashlib.sha256(self.raw).hexdigest(),'assessment':'verified'}]}
    def sign(self,r=None):return self.private.sign(canonical(r or self.review)).hex()
    def test_valid_review_and_issue(self):
        bundle=self.engine.issue(self.contract,self.review,self.sign(),now=1100)
        self.assertEqual(bundle['claim_ids'],['C1'])
        self.assertEqual(bundle['signature'],hmac.new(self.key,canonical(bundle['certificate']),hashlib.sha256).hexdigest())
    def test_unauthorized_reviewer(self):
        r=copy.deepcopy(self.review);r['reviewer']='outsider'
        with self.assertRaises(ReviewRejected):self.engine.issue(self.contract,r,self.sign(r),now=1100)
    def test_tampered_signature(self):
        r=copy.deepcopy(self.review);r['strategy']='other'
        with self.assertRaises(ReviewRejected):self.engine.issue(self.contract,r,self.sign(),now=1100)
    def test_expired(self):
        with self.assertRaises(ReviewRejected):self.engine.issue(self.contract,self.review,self.sign(),now=1400)
    def test_digest_mismatch(self):
        r=copy.deepcopy(self.review);r['claims'][0]['sha256']='0'*64
        with self.assertRaises(ReviewRejected):self.engine.issue(self.contract,r,self.sign(r),now=1100)
    def test_unverified_claim(self):
        c=copy.deepcopy(self.contract);c['evidence']['claims'][0]['status']='UNVERIFIED'
        with self.assertRaises(ReviewRejected):self.engine.issue(c,self.review,self.sign(),now=1100)
    def test_wrong_commit(self):
        c=copy.deepcopy(self.contract);c['context']['source_revision']='b'*64
        with self.assertRaises(ReviewRejected):self.engine.issue(c,self.review,self.sign(),now=1100)
    def test_missing_literal(self):
        r=copy.deepcopy(self.review);r['claims'][0]['literal']='MISSING'
        with self.assertRaises(ReviewRejected):self.engine.issue(self.contract,r,self.sign(r),now=1100)
    def test_duplicate_claim(self):
        r=copy.deepcopy(self.review);r['claims'].append(copy.deepcopy(r['claims'][0]))
        with self.assertRaises(ReviewRejected):self.engine.issue(self.contract,r,self.sign(r),now=1100)
    def test_not_ready(self):
        c=copy.deepcopy(self.contract);c['evidence']['sufficiency']='INVESTIGATE'
        with self.assertRaises(ReviewRejected):self.engine.issue(c,self.review,self.sign(),now=1100)
