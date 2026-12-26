import copy
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from engines.eve import EvidenceValidator,EVEError
from engines.eve_integration import EVEIntegration

class EVETests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        subprocess.run(['git','init','-q','--object-format=sha256',str(self.root)],check=True)
        raw=b'API_LEVEL=34\nAPI_ENABLED=true\n'
        (self.root/'config.txt').write_bytes(raw)
        subprocess.run(['git','-C',str(self.root),'add','config.txt'],check=True)
        subprocess.run(['git','-C',str(self.root),'-c','user.name=Test','-c','user.email=test@example.com','commit','-qm','initial'],check=True)
        self.sha=subprocess.check_output(['git','-C',str(self.root),'rev-parse','HEAD'],text=True).strip()
        self.sia={'task_id':'T1','base_revision':0,'repository_commit':self.sha,'engine':'SIA','candidates':[{'path':'config.txt','commit':self.sha,'status':'CANDIDATE_UNVERIFIED','content':raw.decode(),'sha256':hashlib.sha256(raw).hexdigest(),'size':len(raw)}]}
        self.req={'id':'R1','path':'config.txt','literal':'API_LEVEL=34','scope':'config.txt at commit'}
        self.eve=EvidenceValidator(self.root)
    def test_valid_source(self):
        out=self.eve.evaluate(self.sia,[self.req]);self.assertEqual(out['changes']['evidence']['sufficiency'],'READY')
        self.assertEqual(out['changes']['evidence']['claims'][0]['status'],'SUPPORTED')
    def test_missing_literal(self):
        self.assertEqual(self.eve.evaluate(self.sia,[dict(self.req,literal='API_LEVEL=99')])['changes']['evidence']['sufficiency'],'INVESTIGATE')
    def test_tampered_content(self):
        s=copy.deepcopy(self.sia);s['candidates'][0]['content']='tampered'
        with self.assertRaises(EVEError):self.eve.evaluate(s,[self.req])
    def test_tampered_digest(self):
        s=copy.deepcopy(self.sia);s['candidates'][0]['sha256']='0'*64
        with self.assertRaises(EVEError):self.eve.evaluate(s,[self.req])
    def test_stale_commit(self):
        s=copy.deepcopy(self.sia);s['candidates'][0]['commit']='0'*64
        with self.assertRaises(EVEError):self.eve.evaluate(s,[self.req])
    def test_bad_blob_oid(self):
        s=copy.deepcopy(self.sia);s['candidates'][0]['blob_oid']='0'*64
        with self.assertRaises(EVEError):self.eve.evaluate(s,[self.req])
    def test_contradiction(self):
        r1=dict(self.req,proposition='api',polarity='supports')
        r2=dict(self.req,id='R2',proposition='api',polarity='refutes')
        out=self.eve.evaluate(self.sia,[r1,r2]);self.assertEqual(out['changes']['evidence']['sufficiency'],'INVESTIGATE')
        self.assertEqual(len(out['contradictions']),1)
    def test_duplicate_requirements(self):
        with self.assertRaises(EVEError):self.eve.evaluate(self.sia,[self.req,self.req])
    def test_no_mutation(self):
        old=copy.deepcopy(self.sia);self.eve.evaluate(self.sia,[self.req]);self.assertEqual(self.sia,old)

class IntegrationTests(unittest.TestCase):
    def test_controller_receives_only_evidence(self):
        class Store:
            def read(self,task_id):return {'lifecycle':{'state':'EVIDENCE_GATE','revision':0},'context':{'source_revision':'a'*64}}
        class Controller:
            store=Store()
            def apply(self,proposal):
                assert set(proposal['changes'])=={'evidence'}
                return {'lifecycle':{'revision':1}}
        class Validator:
            def evaluate(self,sia,requirements):
                return {'task_id':'T1','base_revision':0,'repository_commit':'a'*64,'engine':'EVE','changes':{'evidence':{'claims':[],'sufficiency':'INVESTIGATE'}},'contradictions':[]}
        sia={'task_id':'T1','base_revision':0,'repository_commit':'a'*64}
        self.assertEqual(EVEIntegration(Controller(),Validator()).validate_and_apply('T1',sia,[])['contract']['lifecycle']['revision'],1)
    def test_reject_wrong_state(self):
        class Store:
            def read(self,task_id):return {'lifecycle':{'state':'EXECUTION','revision':0},'context':{'source_revision':'a'*64}}
        class Controller:store=Store()
        with self.assertRaises(EVEError):EVEIntegration(Controller(),None).validate_and_apply('T1',{},[])
