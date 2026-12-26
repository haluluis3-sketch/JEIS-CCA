import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from evidence_provenance import validate

def sha(raw): return hashlib.sha256(raw).hexdigest()

class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        subprocess.run(['git','init','-q',str(self.root)], check=True)
        (self.root/'source.txt').write_text('verified source')
        subprocess.run(['git','-C',str(self.root),'add','source.txt'],check=True)
        subprocess.run(['git','-C',str(self.root),'-c','user.name=Test','-c','user.email=test@example.com','commit','-qm','initial'],check=True)
        self.rev = subprocess.check_output(['git','-C',str(self.root),'rev-parse','HEAD'],text=True).strip()
        self.lock = b'{"dependencies":{"library":"1.2.3"}}'
        (self.root/'lock.json').write_bytes(self.lock)
        self.report = b'<testsuite tests="1" failures="0" errors="0"><testcase name="works"/></testsuite>'
        (self.root/'results.xml').write_bytes(self.report)
    def check(self, records): return validate({'version':1,'records':records},self.root)['valid']
    def git_record(self, **overrides):
        d={'type':'git_blob','commit':self.rev,'path':'source.txt','sha256':sha(b'verified source')}; d.update(overrides); return d
    def dep_record(self, **overrides):
        d={'type':'dependency','lockfile':'lock.json','sha256':sha(self.lock),'name':'library','version':'1.2.3'}; d.update(overrides); return d
    def test_git_valid(self): self.assertTrue(self.check([self.git_record()]))
    def test_git_digest_mismatch(self): self.assertFalse(self.check([self.git_record(sha256='0'*64)]))
    def test_git_commit_mismatch(self): self.assertFalse(self.check([self.git_record(commit='0'*40)]))
    def test_git_path_traversal(self): self.assertFalse(self.check([self.git_record(path='../source.txt')]))
    def test_dependency_valid(self): self.assertTrue(self.check([self.dep_record()]))
    def test_dependency_mismatch(self): self.assertFalse(self.check([self.dep_record(version='2.0.0')]))
    def test_test_report_valid(self): self.assertTrue(self.check([{'type':'test_report','report':'results.xml','sha256':sha(self.report)}]))
    def test_test_report_tamper(self): self.assertFalse(self.check([{'type':'test_report','report':'results.xml','sha256':'0'*64}]))
    def test_test_failure(self):
        bad=b'<testsuite failures="1"><testcase name="bad"><failure/></testcase></testsuite>'
        (self.root/'results.xml').write_bytes(bad)
        self.assertFalse(self.check([{'type':'test_report','report':'results.xml','sha256':sha(bad)}]))
    def test_empty_report(self):
        raw=b'<testsuite tests="0"/>'; (self.root/'results.xml').write_bytes(raw)
        self.assertFalse(self.check([{'type':'test_report','report':'results.xml','sha256':sha(raw)}]))

if __name__ == '__main__': unittest.main()
