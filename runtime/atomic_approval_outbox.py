"""One SQLite transaction for signed review, UTC approval and durable outbox.

This is an opt-in service boundary; do not expose it to untrusted engines.
"""
import copy
import hashlib
import json
import time
from .atomic_utc import ReplayRejected, InjectedFailure
from .contract_store import StoreError, ConflictError
from .trusted_reviewer import canonical, ReviewRejected
from .semantic_gate import check_semantic_gate
from .durable_execution import DurableExecutionOrchestrator, OutboxError

class AtomicApprovalOutbox:
    def __init__(self, controller, reviewer_engine, store):
        if controller.store is not store:
            raise ValueError('controller and outbox must share the same store')
        if not isinstance(controller.semantic_key,bytes) or controller.semantic_key!=reviewer_engine.issuer_key:
            raise ReviewRejected('issuer key mismatch')
        self.controller=controller
        self.reviewer=reviewer_engine
        self.store=store
        DurableExecutionOrchestrator(store)
        with store._connect() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS approval_outbox_receipts (
                request_id TEXT PRIMARY KEY, digest TEXT NOT NULL UNIQUE,
                task_id TEXT NOT NULL, utc_result TEXT NOT NULL, outbox_key TEXT NOT NULL)''')

    def commit(self, task_id, expected_revision, review, signature, request_id,
               outbox_key, action, *, inject=None, now=None):
        if not isinstance(request_id,str) or not 1<=len(request_id)<=128:
            raise ValueError('stable request_id required')
        if not isinstance(outbox_key,str) or not 1<=len(outbox_key)<=128:
            raise ValueError('stable outbox key required')
        if not isinstance(action,dict) or set(action)!={'kind','parameters'} or not isinstance(action['kind'],str) or not action['kind'] or not isinstance(action['parameters'],dict):
            raise OutboxError('invalid typed action')
        if not isinstance(signature,str) or len(signature)!=128:
            raise ReviewRejected('invalid reviewer signature')
        try:
            signed=canonical(review)+bytes.fromhex(signature)
            payload=json.dumps(action,sort_keys=True,separators=(',',':'),allow_nan=False)
        except (ValueError,TypeError) as exc:
            raise ReviewRejected('invalid signed request or action') from exc
        digest=hashlib.sha256(signed+b'\0'+outbox_key.encode()+b'\0'+payload.encode()).hexdigest()
        token=hashlib.sha256(signed).hexdigest()
        now=time.time() if now is None else now
        with self.store._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                receipt=db.execute('SELECT digest,task_id,utc_result,outbox_key FROM approval_outbox_receipts WHERE request_id=?',(request_id,)).fetchone()
                if receipt:
                    if receipt[0]!=digest or receipt[1]!=task_id or receipt[3]!=outbox_key:
                        raise ReplayRejected('idempotency key collision')
                    db.execute('COMMIT')
                    return json.loads(receipt[2])
                if db.execute('SELECT 1 FROM approval_outbox_receipts WHERE digest=?',(digest,)).fetchone():
                    raise ReplayRejected('signed operation already consumed')
                if db.execute('SELECT 1 FROM approvals WHERE token=?',(token,)).fetchone():
                    raise ReplayRejected('review consumed by prior approval path')
                if db.execute('SELECT 1 FROM execution_outbox WHERE idempotency_key=?',(outbox_key,)).fetchone():
                    raise OutboxError('outbox key already exists')
                row=db.execute('SELECT revision,body FROM contracts WHERE task_id=?',(task_id,)).fetchone()
                if not row: raise StoreError('task not found')
                if row[0]!=expected_revision: raise ConflictError('stale UTC revision')
                utc=json.loads(row[1])
                if utc['lifecycle']['state']!='DECISION' or utc['decision']['status']!='PENDING' or utc['evidence']['sufficiency']!='READY':
                    raise ReviewRejected('UTC not ready for approval')
                bundle=self.reviewer.issue(utc,review,signature)
                if set(bundle['claim_ids'])!={c['id'] for c in utc['evidence']['claims']}:
                    raise ReviewRejected('incomplete semantic review')
                for claim in utc['evidence']['claims']:
                    claim['status']='VERIFIED'
                check_semantic_gate(utc,bundle['certificate'],bundle['signature'],self.controller.semantic_key)
                utc['decision']['status']='APPROVED'
                utc['execution']['authorized']=True
                utc['lifecycle']['state']='EXECUTION'
                utc['lifecycle']['revision']=expected_revision+1
                utc['lifecycle']['events'].append({'from':'DECISION','to':'EXECUTION','reason':'atomic approval and outbox'})
                self.controller._validate(utc)
                binding=json.dumps({'task_id':task_id,'source_revision':utc['context']['source_revision'],
                                    'strategy':utc['decision']['strategy'],'revision':utc['lifecycle']['revision']},sort_keys=True,separators=(',',':'))
                encoded=self.store._encode(utc)
                db.execute('UPDATE contracts SET revision=?,body=? WHERE task_id=?',(expected_revision+1,encoded,task_id))
                if inject=='after_utc_write': raise InjectedFailure('crash after UTC write before outbox')
                db.execute('INSERT INTO execution_outbox (idempotency_key,task_id,binding,payload,state,next_attempt) VALUES (?,?,?,?,?,?)',
                           (outbox_key,task_id,binding,payload,'PENDING',now))
                if inject=='after_outbox_write': raise InjectedFailure('crash after outbox before receipt')
                db.execute('INSERT INTO approval_outbox_receipts VALUES (?,?,?,?,?)',(request_id,digest,task_id,encoded,outbox_key))
                db.execute('INSERT INTO approvals VALUES (?,?,?,?)',(request_id,token,task_id,encoded))
                db.execute('COMMIT')
            except BaseException:
                db.execute('ROLLBACK')
                raise
        if inject=='after_commit': raise InjectedFailure('response lost after commit')
        return copy.deepcopy(utc)
