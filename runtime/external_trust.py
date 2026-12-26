"""Transactional reference provider and independently signed audit checkpoints.

The provider shares JEIS SQLite for atomic revocation checks. Remote providers
must implement equivalent fencing at the actual effect-commit boundary.
"""
import hashlib
import hmac
import json
import time
from .execution_security import SecurityError

class ProviderFenceError(SecurityError): pass

class FencedSQLiteProvider:
    def __init__(self,store):
        self.store=store
        with store._connect() as db:
            db.execute('CREATE TABLE IF NOT EXISTS provider_effects (idempotency_key TEXT PRIMARY KEY, generation INTEGER NOT NULL, payload TEXT NOT NULL, result TEXT NOT NULL)')

    def execute(self,action,*,idempotency_key,fencing_token,now=None,inject=None):
        if type(fencing_token) is not int or fencing_token<1:raise ProviderFenceError('invalid fencing token')
        now=time.time() if now is None else now
        payload=json.dumps(action,sort_keys=True,separators=(',',':'),allow_nan=False)
        with self.store._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                row=db.execute('''SELECT o.state,o.lease_until,o.payload,f.generation,r.task_id
                    FROM execution_outbox o JOIN execution_fences f ON f.job_key=o.idempotency_key
                    LEFT JOIN revoked_tasks r ON r.task_id=o.task_id WHERE o.idempotency_key=?''',(idempotency_key,)).fetchone()
                if not row or row[0]!='LEASED' or row[1]<=now or row[2]!=payload or row[3]!=fencing_token or row[4] is not None:
                    raise ProviderFenceError('revoked, expired or stale fencing generation')
                existing=db.execute('SELECT payload,result FROM provider_effects WHERE idempotency_key=?',(idempotency_key,)).fetchone()
                if existing:
                    if existing[0]!=payload:raise ProviderFenceError('effect payload mismatch')
                    db.execute('COMMIT');return json.loads(existing[1])
                result={'accepted':True,'kind':action['kind']}
                db.execute('INSERT INTO provider_effects VALUES (?,?,?,?)',(idempotency_key,fencing_token,payload,json.dumps(result)))
                if inject=='before_commit':raise RuntimeError('provider crash before commit')
                db.execute('COMMIT')
            except BaseException:
                db.execute('ROLLBACK');raise
        if inject=='after_commit':raise RuntimeError('provider response lost')
        return result

    def count(self):
        with self.store._connect() as db:
            return db.execute('SELECT count(*) FROM provider_effects').fetchone()[0]

class AuditAnchor:
    """HMAC checkpoint for independent custody; does NOT publish remotely."""
    def __init__(self,store,signing_key):
        if not isinstance(signing_key,bytes) or len(signing_key)<32:raise ValueError('independent anchor key required')
        self.store=store;self.key=signing_key

    @staticmethod
    def _canonical(data):
        return json.dumps(data,sort_keys=True,separators=(',',':'),allow_nan=False).encode()

    def checkpoint(self):
        with self.store._connect() as db:
            row=db.execute('SELECT seq,digest FROM execution_audit ORDER BY seq DESC LIMIT 1').fetchone()
            if not row:raise ValueError('no audit events')
            body={'sequence':row[0],'digest':row[1]}
            return {'checkpoint':body,'mac':hmac.new(self.key,self._canonical(body),hashlib.sha256).hexdigest()}

    def verify(self,anchor):
        if not isinstance(anchor,dict) or set(anchor)!={'checkpoint','mac'}:return False
        body=anchor['checkpoint']
        if not isinstance(body,dict) or set(body)!={'sequence','digest'} or type(body['sequence']) is not int or body['sequence']<1:return False
        expected=hmac.new(self.key,self._canonical(body),hashlib.sha256).hexdigest()
        if not isinstance(anchor['mac'],str) or not hmac.compare_digest(expected,anchor['mac']):return False
        with self.store._connect() as db:
            rows=db.execute('SELECT seq,details,previous_hash,digest FROM execution_audit WHERE seq<=? ORDER BY seq',(body['sequence'],)).fetchall()
        previous='0'*64
        for seq,details,prev,digest in rows:
            if prev!=previous or hashlib.sha256((previous+details).encode()).hexdigest()!=digest:return False
            previous=digest
        return len(rows)==body['sequence'] and rows[-1][3]==body['digest']
