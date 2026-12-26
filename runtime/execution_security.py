"""Security boundary for JEIS durable outbox. External adapters must enforce fences."""
import hashlib
import json
import time
import uuid
from .durable_execution import DurableExecutionOrchestrator, OutboxError

class SecurityError(OutboxError): pass

class SecureExecution(DurableExecutionOrchestrator):
    def __init__(self, store, **kwargs):
        super().__init__(store, **kwargs)
        with store._connect() as db:
            db.execute('CREATE TABLE IF NOT EXISTS revoked_tasks (task_id TEXT PRIMARY KEY, reason TEXT NOT NULL, revoked_at REAL NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS execution_fences (job_key TEXT PRIMARY KEY, generation INTEGER NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS execution_audit (seq INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT NOT NULL, details TEXT NOT NULL, previous_hash TEXT NOT NULL, digest TEXT NOT NULL)')

    @staticmethod
    def _audit(db,event,details):
        row=db.execute('SELECT digest FROM execution_audit ORDER BY seq DESC LIMIT 1').fetchone()
        previous=row[0] if row else '0'*64
        payload=json.dumps({'event':event,'details':details},sort_keys=True,separators=(',',':'))
        digest=hashlib.sha256((previous+payload).encode()).hexdigest()
        db.execute('INSERT INTO execution_audit(event,details,previous_hash,digest) VALUES (?,?,?,?)',(event,payload,previous,digest))

    def verify_audit(self):
        with self.store._connect() as db:
            previous='0'*64
            for event,details,prev,digest in db.execute('SELECT event,details,previous_hash,digest FROM execution_audit ORDER BY seq'):
                if prev!=previous or hashlib.sha256((previous+details).encode()).hexdigest()!=digest:return False
                previous=digest
            return True

    def revoke(self,task_id,reason,*,now=None):
        if not isinstance(reason,str) or not reason.strip():raise SecurityError('reason required')
        now=time.time() if now is None else now
        with self.store._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                if not db.execute('SELECT 1 FROM contracts WHERE task_id=?',(task_id,)).fetchone():raise SecurityError('task missing')
                db.execute('INSERT OR IGNORE INTO revoked_tasks VALUES (?,?,?)',(task_id,reason,now))
                db.execute("UPDATE execution_outbox SET state='CANCELLED',lease_token=NULL,lease_until=NULL,last_error='authorization revoked' WHERE task_id=? AND state IN ('PENDING','LEASED')",(task_id,))
                self._audit(db,'REVOKE',{'task_id':task_id,'reason':reason})
                db.execute('COMMIT')
            except BaseException:
                db.execute('ROLLBACK');raise

    def enqueue(self,task_id,idempotency_key,action,*,now=None):
        with self.store._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                if db.execute('SELECT 1 FROM revoked_tasks WHERE task_id=?',(task_id,)).fetchone():raise SecurityError('authorization revoked')
                if not isinstance(idempotency_key,str) or not 1<=len(idempotency_key)<=128:raise SecurityError('invalid key')
                if not isinstance(action,dict) or set(action)!={'kind','parameters'} or not isinstance(action['kind'],str) or not action['kind'] or not isinstance(action['parameters'],dict):raise SecurityError('invalid action')
                payload=self._json(action)
                row=db.execute('SELECT body FROM contracts WHERE task_id=?',(task_id,)).fetchone()
                if not row:raise SecurityError('task missing')
                utc=json.loads(row[0])
                if (utc['lifecycle']['state']!='EXECUTION' or utc['decision']['status']!='APPROVED' or utc['execution']['authorized'] is not True or utc['evidence']['sufficiency']!='READY' or not utc['evidence']['claims'] or any(c['status']!='VERIFIED' for c in utc['evidence']['claims'])):raise SecurityError('not authorized')
                binding=self._json({'task_id':task_id,'source_revision':utc['context']['source_revision'],'strategy':utc['decision']['strategy'],'revision':utc['lifecycle']['revision']})
                old=db.execute('SELECT task_id,binding,payload,state FROM execution_outbox WHERE idempotency_key=?',(idempotency_key,)).fetchone()
                if old:
                    if old[:3]!=(task_id,binding,payload):raise SecurityError('key collision')
                    db.execute('COMMIT');return old[3]
                db.execute('INSERT INTO execution_outbox (idempotency_key,task_id,binding,payload,state,next_attempt) VALUES (?,?,?,?,?,?)',(idempotency_key,task_id,binding,payload,'PENDING',time.time() if now is None else now))
                self._audit(db,'ENQUEUE',{'task_id':task_id,'key':idempotency_key})
                db.execute('COMMIT');return 'PENDING'
            except BaseException:
                db.execute('ROLLBACK');raise

    def claim(self,worker_id,*,now=None):
        if not isinstance(worker_id,str) or not worker_id:raise SecurityError('worker required')
        now=time.time() if now is None else now
        with self.store._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                row=db.execute("SELECT o.idempotency_key,o.payload,o.attempts FROM execution_outbox o LEFT JOIN revoked_tasks r ON r.task_id=o.task_id WHERE o.state='PENDING' AND o.next_attempt<=? AND r.task_id IS NULL ORDER BY o.next_attempt,o.idempotency_key LIMIT 1",(now,)).fetchone()
                if not row:db.execute('COMMIT');return None
                key,payload,attempts=row;token=str(uuid.uuid4())
                fence=db.execute('SELECT generation FROM execution_fences WHERE job_key=?',(key,)).fetchone()
                generation=(fence[0] if fence else 0)+1
                db.execute('INSERT INTO execution_fences VALUES (?,?) ON CONFLICT(job_key) DO UPDATE SET generation=excluded.generation',(key,generation))
                db.execute("UPDATE execution_outbox SET state='LEASED',lease_token=?,lease_until=?,attempts=? WHERE idempotency_key=?",(token,now+self.lease_seconds,attempts+1,key))
                self._audit(db,'CLAIM',{'key':key,'generation':generation,'worker':worker_id})
                db.execute('COMMIT')
                return {'key':key,'action':json.loads(payload),'token':token,'attempt':attempts+1,'generation':generation}
            except BaseException:
                db.execute('ROLLBACK');raise

    def authorize_effect(self,job,*,now=None):
        now=time.time() if now is None else now
        with self.store._connect() as db:
            row=db.execute('''SELECT o.state,o.lease_token,o.lease_until,f.generation,r.task_id FROM execution_outbox o JOIN execution_fences f ON f.job_key=o.idempotency_key LEFT JOIN revoked_tasks r ON r.task_id=o.task_id WHERE o.idempotency_key=?''',(job['key'],)).fetchone()
            if not row or row[0]!='LEASED' or row[1]!=job['token'] or row[2]<=now or row[3]!=job['generation'] or row[4] is not None:raise SecurityError('revoked or stale worker fence')
            return True

    def run_once(self,worker_id,adapter,*,now=None,inject=None):
        job=self.claim(worker_id,now=now)
        if job is None:return None
        if inject=='before_dispatch':raise RuntimeError('injected crash before dispatch')
        self.authorize_effect(job,now=now)
        try:result=adapter.execute(job['action'],idempotency_key=job['key'],fencing_token=job['generation'])
        except Exception as exc:return self.acknowledge(job,error=exc,now=now)
        if inject=='after_dispatch':raise RuntimeError('injected crash after dispatch')
        return self.acknowledge(job,result=result,now=now)
