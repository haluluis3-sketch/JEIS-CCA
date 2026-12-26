import hashlib
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from trusted_ci import bind
REPORT=b'<testsuite tests="1"><testcase name="ok"/></testsuite>'
SHA='a'*40
def fixture():
    return {'context':{'source_revision':SHA}}, {'version':1,'repository':'owner/repo','commit':SHA,'run_id':123,'conclusion':'success','tests_run':1,'report_sha256':hashlib.sha256(REPORT).hexdigest()}
class Tests(unittest.TestCase):
    def test_valid_binding(self): self.assertEqual(bind(*fixture(),REPORT),[])
    def test_wrong_commit(self):
        u,e=fixture(); u['context']['source_revision']='b'*40; self.assertTrue(bind(u,e,REPORT))
    def test_tampered_report(self): self.assertTrue(bind(*fixture(),b'tampered'))
    def test_failed_run(self):
        u,e=fixture(); e['conclusion']='failure'; self.assertTrue(bind(u,e,REPORT))
    def test_zero_tests(self):
        u,e=fixture(); e['tests_run']=0; self.assertTrue(bind(u,e,REPORT))
    def test_attestation_required(self): self.assertTrue(bind(*fixture(),REPORT,require_attestation=True,attested=False))
    def test_attestation_verified(self): self.assertEqual(bind(*fixture(),REPORT,require_attestation=True,attested=True),[])
