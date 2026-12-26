"""Crash-window and replay tests for combined approval and outbox transaction."""
import unittest
from test_atomic_utc import AtomicE2E
from runtime.atomic_approval_outbox import AtomicApprovalOutbox
from runtime.atomic_utc import InjectedFailure, ReplayRejected
from runtime.durable_execution import DurableExecutionOrchestrator
from runtime.contract_store import ConflictError
from runtime.trusted_reviewer import ReviewRejected

class ApprovalOutboxTests(AtomicE2E):
    def setUp(self):
        super().setUp()
        self.bridge=AtomicApprovalOutbox(self.controller,self.engine,self.atomic)
        self.orch=DurableExecutionOrchestrator(self.atomic)
        self.action={'kind':'record-test-effect','parameters':{'ticket':'T-1'}}
    def ready(self):
        self.prepare(); pending=self.provisional(); review=self.review()
        return pending['lifecycle']['revision'],review,self.sign(review)
    def commit(self,rev,review,sig,request='request-1',key='job-1',action=None,inject=None):
        return self.bridge.commit(self.task,rev,review,sig,request,key,self.action if action is None else action,inject=inject,now=100)
    def test_atomic_success_and_idempotent_retry(self):
        rev,review,sig=self.ready(); result=self.commit(rev,review,sig)
        self.assertEqual(result['lifecycle']['state'],'EXECUTION')
        self.assertEqual(result['decision']['status'],'APPROVED')
        self.assertEqual(self.orch.status('job-1')['state'],'PENDING')
        self.assertEqual(self.commit(rev,review,sig),result)
        self.assertEqual(self.state()['lifecycle']['revision'],rev+1)
    def test_crash_after_utc_write_rollback(self):
        rev,review,sig=self.ready(); before=self.state()
        with self.assertRaises(InjectedFailure):self.commit(rev,review,sig,inject='after_utc_write')
        self.assertEqual(self.state(),before)
        self.assertIsNone(self.orch.status('job-1'))
        self.assertEqual(self.commit(rev,review,sig)['lifecycle']['state'],'EXECUTION')
    def test_crash_after_outbox_write_rollback(self):
        rev,review,sig=self.ready(); before=self.state()
        with self.assertRaises(InjectedFailure):self.commit(rev,review,sig,inject='after_outbox_write')
        self.assertEqual(self.state(),before)
        self.assertIsNone(self.orch.status('job-1'))
        self.assertEqual(self.commit(rev,review,sig)['decision']['status'],'APPROVED')
    def test_lost_response_after_commit_recovered(self):
        rev,review,sig=self.ready()
        with self.assertRaises(InjectedFailure):self.commit(rev,review,sig,inject='after_commit')
        reopened=AtomicApprovalOutbox(self.controller,self.engine,self.atomic)
        result=reopened.commit(self.task,rev,review,sig,'request-1','job-1',self.action)
        self.assertEqual(result['lifecycle']['state'],'EXECUTION')
        self.assertEqual(self.orch.status('job-1')['state'],'PENDING')
    def test_replay_new_request_rejected(self):
        rev,review,sig=self.ready(); self.commit(rev,review,sig)
        with self.assertRaises(ReplayRejected):self.commit(rev,review,sig,request='request-2',key='job-2')
    def test_idempotency_key_payload_collision(self):
        rev,review,sig=self.ready(); self.commit(rev,review,sig)
        with self.assertRaises(ReplayRejected):self.commit(rev,review,sig,action={'kind':'other','parameters':{}})
    def test_forged_review_no_write(self):
        rev,review,sig=self.ready(); before=self.state()
        with self.assertRaises(ReviewRejected):self.commit(rev,review,'00'*64)
        self.assertEqual(self.state(),before)
        self.assertIsNone(self.orch.status('job-1'))
    def test_stale_revision_no_write(self):
        rev,review,sig=self.ready(); before=self.state()
        with self.assertRaises(ConflictError):self.commit(0,review,sig)
        self.assertEqual(self.state(),before)
        self.assertIsNone(self.orch.status('job-1'))
    def test_legacy_review_token_replay_rejected(self):
        rev,review,sig=self.ready(); self.commit(rev,review,sig)
        with self.assertRaises(ReplayRejected):
            self.atomic.approve_and_execute(self.controller,self.engine,self.task,rev,review,sig,'legacy-request')

if __name__=='__main__': unittest.main()
