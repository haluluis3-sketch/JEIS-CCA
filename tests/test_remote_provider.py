import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from runtime.remote_provider import RemoteProvider, RemoteRejected, sign_message, ImmutableAnchorSink

class RemoteTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.private=Ed25519PrivateKey.generate()
        self.provider=RemoteProvider(Path(tmp.name)/'remote.sqlite',self.private.public_key(),audience='provider-a',max_sync_age=30)
        self.sync={'type':'revocations','audience':'provider-a','epoch':1,'issued':100,'expires':120,'revoked':[]}
        self.cap={'type':'execution','audience':'provider-a','task_id':'T1','source_revision':'a'*64,'strategy':'fix','idempotency_key':'job-1','generation':1,'action':{'kind':'record','parameters':{}},'issued':100,'expires':120,'revocation_epoch':1}
    def sign(self,x):return sign_message(self.private,x)
    def test_valid_and_dedup(self):
        self.provider.synchronize(self.sign(self.sync),now=101)
        self.assertEqual(self.provider.execute(self.sign(self.cap),now=101),{'accepted':True,'kind':'record'})
        self.assertEqual(self.provider.execute(self.sign(self.cap),now=101),{'accepted':True,'kind':'record'})
    def test_forged_capability(self):
        self.provider.synchronize(self.sign(self.sync),now=101)
        signed=self.sign(self.cap);signed['body']['action']['kind']='malicious'
        with self.assertRaises(RemoteRejected):self.provider.execute(signed,now=101)
    def test_stale_revocation_fail_closed(self):
        self.provider.synchronize(self.sign(self.sync),now=101)
        with self.assertRaises(RemoteRejected):self.provider.execute(self.sign(self.cap),now=121)
    def test_revoked_task_and_epoch(self):
        self.provider.synchronize(self.sign(self.sync),now=101)
        newer=dict(self.sync,epoch=2,revoked=['T1'])
        self.provider.synchronize(self.sign(newer),now=102)
        with self.assertRaises(RemoteRejected):self.provider.execute(self.sign(self.cap),now=102)
        with self.assertRaises(RemoteRejected):self.provider.execute(self.sign(dict(self.cap,revocation_epoch=2)),now=102)
        with self.assertRaises(RemoteRejected):self.provider.synchronize(self.sign(self.sync),now=102)
    def test_crash_before_and_after_commit(self):
        self.provider.synchronize(self.sign(self.sync),now=101)
        with self.assertRaises(RuntimeError):self.provider.execute(self.sign(self.cap),now=101,inject='before_commit')
        with self.assertRaises(RuntimeError):self.provider.execute(self.sign(self.cap),now=101,inject='after_commit')
        self.assertEqual(self.provider.execute(self.sign(self.cap),now=101)['accepted'],True)
    def test_anchor_sink_write_once_contract(self):
        saved={}
        def put_once(key,body):
            if key in saved:raise ValueError('immutable collision')
            saved[key]=body
        sink=ImmutableAnchorSink(put_once)
        signed=self.sign({'sequence':1,'digest':'a'*64})
        key=sink.publish(signed)
        self.assertIn(key,saved)
        with self.assertRaises(ValueError):sink.publish(signed)

if __name__=='__main__':unittest.main()
