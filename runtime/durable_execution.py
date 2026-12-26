"""Transactional outbox for approved UTC actions; at-least-once dispatch.

Adapters MUST enforce idempotency_key durably. No shell execution is provided.
"""
import json
import time
import uuid

class OutboxError(ValueError): pass
class DispatchCrash(RuntimeError): pass

class DurableExecutionOrchestrator:
    def __init__(self, atomic_store, *, lease_seconds=30, max_attempts=3):
        if lease_seconds<=0 or max_attempts<1: raise ValueError('invalid retry policy')
        self.store=atomic_store
        self.lease_seconds=lease_seconds
        self.max_attempts=max_attempts
        with self.store._connect() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS execution_outbox (
                idempotency_key TEXT PRIMARY KEY, task_id TEXT NOT NULL,
                binding TEXT NOT NULL, payload TEXT NOT NULL, state TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0, lease_token TEXT,
                lease_until REAL, next_attempt REAL NOT NULL DEFAULT 0,
                result TEXT, last_error TEXT)''')

    @staticmethod
    def _json(data):
        return json.dumps(data,sort_keys=True,separators=(',',':'),allow_nan=False)

    def enqueue(self, task_id, idempotency_key, action, *, now=None):
        """Atomically bind a dispatch intent to an approved UTC snapshot."""
        if not isinstance(idempotency_key,str) or not 1<=len(idempotency_key)<=128:
            raise OutboxError('stable idempotency key required')
        if not isinstance(action,dict) or set(action)!={'kind','parameters'} or not isinstance(action['kind'],str) or not action['kind'] or not isinstance(action['parameters'],dict):
            raise OutboxError('invalid typed action')
        payload=self._json(action)
        with self.store._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                row=db.execute('SELECT body FROM contracts WHERE task_id=?',(task_id,)).fetchone()
                if not row: raise OutboxError('task missing')
                utc=json.loads(row[0])
                if (utc['lifecycle']['state']!='EXECUTION' or utc['decision']['status']!='APPROVED'
                    or utc['execution']['authorized'] is not True or utc['evidence']['sufficiency']!='READY'
                    or any(c['status']!='VERIFIED' for c in utc['evidence']['claims'])):
                    raise OutboxError('execution not authorized')
                binding=self._json({'task_id':task_id,'source_revision':utc['context']['source_revision'],
                                    'strategy':utc['decision']['strategy'],'revision':utc['lifecycle']['revision']})
                existing=db.execute('SELECT task_id,binding,payload,state FROM execution_outbox WHERE idempotency_key=?',(idempotency_key,)).fetchone()
                if existing:
                    if existing[:3]!=(task_id,binding,payload):
                        raise OutboxError('idempotency key collision')
                    db.execute('COMMIT')
                    return existing[3]
                db.execute('INSERT INTO execution_outbox (idempotency_key,task_id,binding,payload,state,next_attempt) VALUES (?,?,?,?,?,?)',
                           (idempotency_key,task_id,binding,payload,'PENDING',time.time() if now is None else now))
                db.execute('COMMIT')
                return 'PENDING'
            except BaseException:
                db.execute('ROLLBACK'); raise

    def reconcile(self, *, now=None):
        """Requeue expired leases; stale workers cannot acknowledge new leases."""
        now=time.time() if now is None else now
        with self.store._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                rows=db.execute("SELECT idempotency_key,attempts FROM execution_outbox WHERE state='LEASED' AND lease_until<=?",(now,)).fetchall()
                for key,attempts in rows:
                    state='DEAD' if attempts>=self.max_attempts else 'PENDING'
                    db.execute('UPDATE execution_outbox SET state=?,lease_token=NULL,lease_until=NULL,next_attempt=?,last_error=? WHERE idempotency_key=?',
                               (state,now,'lease expired',key))
                db.execute('COMMIT')
                return len(rows)
            except BaseException:
                db.execute('ROLLBACK'); raise

    def claim(self, worker_id, *, now=None):
        if not isinstance(worker_id,str) or not worker_id: raise OutboxError('worker identity required')
        now=time.time() if now is None else now
        with self.store._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                row=db.execute("SELECT idempotency_key,payload,attempts FROM execution_outbox WHERE state='PENDING' AND next_attempt<=? ORDER BY next_attempt,idempotency_key LIMIT 1",(now,)).fetchone()
                if not row:
                    db.execute('COMMIT'); return None
                key,payload,attempts=row; token=str(uuid.uuid4())
                db.execute("UPDATE execution_outbox SET state='LEASED',lease_token=?,lease_until=?,attempts=? WHERE idempotency_key=?",
                           (token,now+self.lease_seconds,attempts+1,key))
                db.execute('COMMIT')
                return {'key':key,'action':json.loads(payload),'token':token,'attempt':attempts+1}
            except BaseException:
                db.execute('ROLLBACK'); raise

    def acknowledge(self, job, *, result=None, error=None, now=None):
        now=time.time() if now is None else now
        with self.store._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                row=db.execute('SELECT state,lease_token,attempts,lease_until FROM execution_outbox WHERE idempotency_key=?',(job['key'],)).fetchone()
                if not row or row[0]!='LEASED' or row[1]!=job['token'] or row[3]<=now:
                    raise OutboxError('stale or expired lease acknowledgement')
                if error is None:
                    state='SUCCEEDED'; delay=now
                else:
                    state='DEAD' if row[2]>=self.max_attempts else 'PENDING'
                    delay=now+min(2**(row[2]-1),60)
                db.execute('UPDATE execution_outbox SET state=?,lease_token=NULL,lease_until=NULL,next_attempt=?,result=?,last_error=? WHERE idempotency_key=?',
                           (state,delay,self._json(result) if error is None else None,str(error)[:512] if error is not None else None,job['key']))
                db.execute('COMMIT'); return state
            except BaseException:
                db.execute('ROLLBACK'); raise

    def run_once(self, worker_id, adapter, *, now=None, inject=None):
        job=self.claim(worker_id,now=now)
        if job is None: return None
        if inject=='before_dispatch': raise DispatchCrash('crash before dispatch')
        try:
            result=adapter.execute(job['action'],idempotency_key=job['key'])
        except Exception as exc:
            return self.acknowledge(job,error=exc,now=now)
        if inject=='after_dispatch': raise DispatchCrash('crash after external effect before acknowledgement')
        return self.acknowledge(job,result=result,now=now)

    def status(self, key):
        with self.store._connect() as db:
            row=db.execute('SELECT state,attempts,result,last_error FROM execution_outbox WHERE idempotency_key=?',(key,)).fetchone()
            return None if row is None else {'state':row[0],'attempts':row[1],
                                             'result':json.loads(row[2]) if row[2] else None,'last_error':row[3]}
