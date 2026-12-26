"""Durable outbox: authorization, leases, reconciliation and deduplicated effects."""
import json
import sqlite3
import unittest
from test_atomic_utc import AtomicE2E
from runtime.durable_execution import DurableExecutionOrchestrator, OutboxError, DispatchCrash

class DurableAdapter:
    """Simulated external provider with its OWN durable idempotency database."""
    def __init__(self, path):
        self.path=str(path)
        with sqlite3.connect(self.path) as db:
            db.execute('CREATE TABLE IF NOT EXISTS effects (key TEXT PRIMARY KEY, result TEXT NOT NULL)')
    def execute(self, action, *, idempotency_key):
        with sqlite3.connect(self.path) as db:
            row=db.execute('SELECT result FROM effects WHERE key=?',(idempotency_key,)).fetchone()
            if row: return json.loads(row[0])
            result={'accepted':True,'kind':action['kind']}
            db.execute('INSERT INTO effects VALUES (?,?)',(idempotency_key,json.dumps(result)))
            return result
    def count(self):
        with sqlite3.connect(self.path) as db:
            return db.execute('SELECT count(*) FROM effects').fetchone()[0]

class OutboxTests(AtomicE2E):
    def setUp(self):
        super().setUp()
        self.orch=DurableExecutionOrchestrator(self.atomic,lease_seconds=5,max_attempts=2)
        self.adapter=DurableAdapter(self.root/'external.sqlite')
        self.action={'kind':'record-test-effect','parameters':{'ticket':'T-1'}}

    def authorize(self):
        self.prepare(); pending=self.provisional(); review=self.review()
        return self.atomic.approve_and_execute(self.controller,self.engine,self.task,
                pending['lifecycle']['revision'],review,self.sign(review),'approve-once')

    def test_no_dispatch_before_authorization(self):
        with self.assertRaises(OutboxError):
            self.orch.enqueue(self.task,'action-1',self.action,now=100)
        self.assertIsNone(self.orch.status('action-1'))

    def test_success_and_duplicate_enqueue(self):
        self.authorize()
        self.assertEqual(self.orch.enqueue(self.task,'action-1',self.action,now=100),'PENDING')
        self.assertEqual(self.orch.run_once('worker',self.adapter,now=100),'SUCCEEDED')
        self.assertEqual(self.orch.enqueue(self.task,'action-1',self.action,now=100),'SUCCEEDED')
        self.assertEqual(self.adapter.count(),1)
        self.assertEqual(self.orch.status('action-1')['attempts'],1)

    def test_crash_after_effect_reconcile_idempotent(self):
        self.authorize(); self.orch.enqueue(self.task,'action-1',self.action,now=100)
        with self.assertRaises(DispatchCrash):
            self.orch.run_once('worker-a',self.adapter,now=100,inject='after_dispatch')
        self.assertEqual(self.adapter.count(),1)
        self.assertEqual(self.orch.status('action-1')['state'],'LEASED')
        self.assertEqual(self.orch.reconcile(now=106),1)
        reopened=DurableExecutionOrchestrator(self.atomic,lease_seconds=5,max_attempts=2)
        self.assertEqual(reopened.run_once('worker-b',self.adapter,now=106),'SUCCEEDED')
        self.assertEqual(self.adapter.count(),1)
        self.assertEqual(reopened.status('action-1')['attempts'],2)

    def test_crash_before_dispatch_reconcile(self):
        self.authorize(); self.orch.enqueue(self.task,'action-1',self.action,now=100)
        with self.assertRaises(DispatchCrash):
            self.orch.run_once('worker',self.adapter,now=100,inject='before_dispatch')
        self.assertEqual(self.adapter.count(),0)
        self.orch.reconcile(now=106)
        self.assertEqual(self.orch.run_once('worker',self.adapter,now=106),'SUCCEEDED')
        self.assertEqual(self.adapter.count(),1)

    def test_stale_acknowledgement_rejected(self):
        self.authorize(); self.orch.enqueue(self.task,'action-1',self.action,now=100)
        old=self.orch.claim('worker-a',now=100)
        self.orch.reconcile(now=106)
        fresh=self.orch.claim('worker-b',now=106)
        with self.assertRaises(OutboxError):
            self.orch.acknowledge(old,result={'ok':True},now=106)
        self.assertEqual(self.orch.acknowledge(fresh,result={'ok':True},now=106),'SUCCEEDED')

    def test_idempotency_collision(self):
        self.authorize(); self.orch.enqueue(self.task,'action-1',self.action,now=100)
        with self.assertRaises(OutboxError):
            self.orch.enqueue(self.task,'action-1',{'kind':'other','parameters':{}},now=100)

    def test_retry_exhaustion_dead_letter(self):
        class Failing:
            def execute(self, action, *, idempotency_key): raise RuntimeError('provider unavailable')
        self.authorize(); self.orch.enqueue(self.task,'action-1',self.action,now=100)
        self.assertEqual(self.orch.run_once('worker',Failing(),now=100),'PENDING')
        self.assertEqual(self.orch.run_once('worker',Failing(),now=101),'DEAD')
        self.assertEqual(self.orch.status('action-1')['attempts'],2)
        self.assertIsNone(self.orch.run_once('worker',Failing(),now=102))

if __name__=='__main__': unittest.main()
