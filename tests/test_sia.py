import copy
import subprocess
import tempfile
import unittest
from pathlib import Path
from engines.sia import ReadOnlySIA, SIAError

class SIATests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        subprocess.run(['git', 'init', '-q', '--object-format=sha256', str(self.root)], check=True)
        (self.root/'source.py').write_text('VALUE = 1\n')
        subprocess.run(['git', '-C', str(self.root), 'add', 'source.py'], check=True)
        subprocess.run(['git', '-C', str(self.root), '-c', 'user.name=Test', '-c', 'user.email=test@example.com', 'commit', '-qm', 'initial'], check=True)
        self.sha = subprocess.check_output(['git', '-C', str(self.root), 'rev-parse', 'HEAD'], text=True).strip()
        self.contract = {'task_id': 'T1', 'context': {'source_revision': self.sha}, 'lifecycle': {'revision': 0}}
        self.sia = ReadOnlySIA(self.root)

    def test_pinned_content(self):
        result = self.sia.collect(self.contract, ['source.py'])
        self.assertEqual(result['candidates'][0]['content'], 'VALUE = 1\n')
        self.assertEqual(result['candidates'][0]['status'], 'CANDIDATE_UNVERIFIED')
        self.assertEqual(len(result['repository_commit']), 64)

    def test_worktree_change_not_used(self):
        (self.root/'source.py').write_text('VALUE = 999\n')
        self.assertEqual(self.sia.collect(self.contract, ['source.py'])['candidates'][0]['content'], 'VALUE = 1\n')

    def test_missing_file(self):
        with self.assertRaises(SIAError): self.sia.collect(self.contract, ['missing.py'])

    def test_traversal(self):
        with self.assertRaises(SIAError): self.sia.collect(self.contract, ['../secret'])

    def test_unpinned(self):
        c = copy.deepcopy(self.contract); c['context']['source_revision'] = 'main'
        with self.assertRaises(SIAError): self.sia.collect(c, ['source.py'])

    def test_budget(self):
        with self.assertRaises(SIAError): ReadOnlySIA(self.root, max_files=1).collect(self.contract, ['a', 'b'])

    def test_duplicate(self):
        with self.assertRaises(SIAError): self.sia.collect(self.contract, ['source.py', 'source.py'])

    def test_does_not_mutate_contract(self):
        before = copy.deepcopy(self.contract)
        self.sia.collect(self.contract, ['source.py'])
        self.assertEqual(self.contract, before)

    def test_symlink_rejected(self):
        (self.root/'link.py').symlink_to('source.py')
        subprocess.run(['git', '-C', str(self.root), 'add', 'link.py'], check=True)
        subprocess.run(['git', '-C', str(self.root), '-c', 'user.name=Test', '-c', 'user.email=test@example.com', 'commit', '-qm', 'link'], check=True)
        c = copy.deepcopy(self.contract)
        c['context']['source_revision'] = subprocess.check_output(['git','-C',str(self.root),'rev-parse','HEAD'],text=True).strip()
        with self.assertRaises(SIAError): self.sia.collect(c, ['link.py'])
