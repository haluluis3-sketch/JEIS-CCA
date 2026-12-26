"""Security tests: revocation, worker fencing, audit tamper, concurrent claims."""
import concurrent.futures
import unittest
from test_atomic_utc import AtomicE2E
from runtime.atomic_approval_outbox import AtomicApprovalOutbox
from runtime.execution_security import SecureExecution, SecurityError
from runtime.durable_execution import OutboxError

class SecurityTests(AtomicE2E):
    def setUp(self):
        super().setUp()
        self.secure=SecureExecution(self.atomic,lease_seconds=5,max_attempts=3)
        self.bridge=AtomicApprovalOutbox(self.controller,self.engine,self.atomic)
        self.action={'kind':'record-test-effect','parameters':{'ticket':'T-1'}}
    def ready(self):
        self.prepare(); pending=self.provisional(); review=self.review()
        self.bridge.commit(self.task,pending['lifecycle']['revision'],review,self.sign(review),'request-1','job-1',self.action,now=100)
    def test_revocation_cancels_pending_and_blocks_enqueue(self):
        self.ready(); self.secure.revoke(self.task,'operator revoked',now=101)
        self.assertEqual(self.secure.status('job-1')['state'],'CANCELLED')
        with self.assertRaises(SecurityError):self.secure.enqueue(self.task,'job-2',self.action,now=102)
        self.assertIsNone(self.secure.claim('worker',now=102))
        self.assertTrue(self.secure.verify_audit())
    def test_revocation_invalidates_leased_worker(self):
        self.ready(); job=self.secure.claim('worker',now=100)
        self.secure.revoke(self.task,'stop',now=101)
        with self.assertRaises(SecurityError):self.secure.authorize_effect(job,now=101)
        with self.assertRaises(OutboxError):self.secure.acknowledge(job,result={'ok':True},now=101)
    def test_fence_increases_after_reconcile(self):
        self.ready(); first=self.secure.claim('a',now=100)
        self.secure.reconcile(now=106)
        second=self.secure.claim('b',now=106)
        self.assertGreater(second['generation'],first['generation'])
        with self.assertRaises(SecurityError):self.secure.authorize_effect(first,now=106)
        self.assertTrue(self.secure.authorize_effect(second,now=106))
    def test_concurrent_claim_one_winner(self):
        self.ready()
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            jobs=list(pool.map(lambda n:self.secure.claim('w'+str(n),now=100),range(8)))
        self.assertEqual(sum(job is not None for job in jobs),1)
        self.assertEqual(self.secure.status('job-1')['attempts'],1)
    def test_audit_tampering_detected(self):
        self.ready(); self.secure.claim('worker',now=100)
        self.assertTrue(self.secure.verify_audit())
        with self.atomic._connect() as db:
            db.execute("UPDATE execution_audit SET details='tampered' WHERE seq=(SELECT MIN(seq) FROM execution_audit)")
        self.assertFalse(self.secure.verify_audit())
    def test_revoke_and_claim_race_fail_closed(self):
        self.ready()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            future=pool.submit(self.secure.claim,'worker',now=100)
            self.secure.revoke(self.task,'stop',now=100)
            job=future.result()
        self.assertEqual(self.secure.status('job-1')['state'],'CANCELLED')
        if job is not None:
            with self.assertRaises(SecurityError):self.secure.authorize_effect(job,now=100)

if __name__=='__main__':unittest.main()
