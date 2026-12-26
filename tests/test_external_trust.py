"""Provider-side fencing and audit anchoring integration tests."""
import copy
import unittest
from test_execution_security import SecurityTests
from runtime.external_trust import FencedSQLiteProvider, ProviderFenceError, AuditAnchor

class TrustTests(SecurityTests):
    def setUp(self):
        super().setUp()
        self.provider=FencedSQLiteProvider(self.atomic)
        self.anchor=AuditAnchor(self.atomic,b'A'*32)
    def test_provider_effect_and_durable_dedup(self):
        self.ready(); job=self.secure.claim('a',now=100)
        expected={'accepted':True,'kind':'record-test-effect'}
        self.assertEqual(self.provider.execute(job['action'],idempotency_key=job['key'],fencing_token=job['generation'],now=100),expected)
        self.assertEqual(self.provider.execute(job['action'],idempotency_key=job['key'],fencing_token=job['generation'],now=100),expected)
        self.assertEqual(self.provider.count(),1)
    def test_provider_rejects_revoked_inflight(self):
        self.ready(); job=self.secure.claim('a',now=100)
        self.secure.revoke(self.task,'stop',now=101)
        with self.assertRaises(ProviderFenceError):
            self.provider.execute(job['action'],idempotency_key=job['key'],fencing_token=job['generation'],now=101)
        self.assertEqual(self.provider.count(),0)
    def test_provider_rejects_stale_fence(self):
        self.ready(); old=self.secure.claim('a',now=100)
        self.secure.reconcile(now=106); fresh=self.secure.claim('b',now=106)
        with self.assertRaises(ProviderFenceError):
            self.provider.execute(old['action'],idempotency_key=old['key'],fencing_token=old['generation'],now=106)
        self.provider.execute(fresh['action'],idempotency_key=fresh['key'],fencing_token=fresh['generation'],now=106)
        self.assertEqual(self.provider.count(),1)
    def test_provider_rollback_and_lost_response(self):
        self.ready(); job=self.secure.claim('a',now=100)
        with self.assertRaises(RuntimeError):
            self.provider.execute(job['action'],idempotency_key=job['key'],fencing_token=job['generation'],now=100,inject='before_commit')
        self.assertEqual(self.provider.count(),0)
        with self.assertRaises(RuntimeError):
            self.provider.execute(job['action'],idempotency_key=job['key'],fencing_token=job['generation'],now=100,inject='after_commit')
        self.assertEqual(self.provider.count(),1)
        self.provider.execute(job['action'],idempotency_key=job['key'],fencing_token=job['generation'],now=100)
        self.assertEqual(self.provider.count(),1)
    def test_audit_anchor_detects_tamper(self):
        self.ready(); self.secure.claim('a',now=100)
        checkpoint=self.anchor.checkpoint()
        self.assertTrue(self.anchor.verify(checkpoint))
        altered=copy.deepcopy(checkpoint); altered['checkpoint']['digest']='0'*64
        self.assertFalse(self.anchor.verify(altered))
        with self.atomic._connect() as db:
            db.execute("UPDATE execution_audit SET details='forged' WHERE seq=1")
        self.assertFalse(self.anchor.verify(checkpoint))

if __name__=='__main__':unittest.main()
