"""Atomic UTC store: SQLite WAL, FULL sync, idempotent signed-review execution."""
import copy
import hashlib
import json
import sqlite3
from pathlib import Path
from .contract_store import StoreError, ConflictError
from .trusted_reviewer import canonical, ReviewRejected
from .semantic_gate import check_semantic_gate

class ReplayRejected(StoreError): pass
class InjectedFailure(RuntimeError): pass

class AtomicUTCStore:
    def __init__(self, path):
        self.path=str(Path(path))
        Path(self.path).parent.mkdir(parents=True,exist_ok=True)
        with self._connect() as db:
            db.execute('CREATE TABLE IF NOT EXISTS contracts (task_id TEXT PRIMARY KEY, revision INTEGER NOT NULL, body TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS approvals (request_id TEXT PRIMARY KEY, token TEXT NOT NULL UNIQUE, task_id TEXT NOT NULL, result TEXT NOT NULL)')

    def _connect(self):
        db=sqlite3.connect(self.path,timeout=30,isolation_level=None)
        db.execute('PRAGMA journal_mode=WAL')
        db.execute('PRAGMA synchronous=FULL')
        db.execute('PRAGMA busy_timeout=30000')
        return db

    @staticmethod
    def _encode(data):
        return json.dumps(data,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)

    def read(self, task_id):
        with self._connect() as db:
            row=db.execute('SELECT body FROM contracts WHERE task_id=?',(task_id,)).fetchone()
            if not row: raise StoreError('task not found')
            return json.loads(row[0])

    def create(self, data, validate):
        validate(data)
        with self._connect() as db:
            try:
                db.execute('INSERT INTO contracts VALUES (?,?,?)',(data['task_id'],data['lifecycle']['revision'],self._encode(data)))
            except sqlite3.IntegrityError as exc:
                raise ConflictError('task already exists') from exc

    def update(self, task_id, expected_revision, transform, validate):
        with self._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                row=db.execute('SELECT revision,body FROM contracts WHERE task_id=?',(task_id,)).fetchone()
                if not row: raise StoreError('task not found')
                if row[0]!=expected_revision: raise ConflictError('stale contract revision')
                data=transform(copy.deepcopy(json.loads(row[1])))
                if data['task_id']!=task_id or data['lifecycle']['revision']!=expected_revision+1:
                    raise StoreError('invalid identity or revision')
                validate(data)
                db.execute('UPDATE contracts SET revision=?,body=? WHERE task_id=?',(expected_revision+1,self._encode(data),task_id))
                db.execute('COMMIT')
                return copy.deepcopy(data)
            except BaseException:
                db.execute('ROLLBACK')
                raise

    def approve_and_execute(self, controller, reviewer_engine, task_id, expected_revision,
                            review, signature, request_id, *, inject=None):
        """Atomically persist reviewed claims, approval, execution and replay token.

        before_commit injection rolls back; after_commit simulates a lost response.
        Same request_id and signed review returns persisted response after recovery.
        """
        if not isinstance(request_id,str) or not 1<=len(request_id)<=128:
            raise ValueError('stable idempotency request_id required')
        if not isinstance(signature,str) or len(signature)!=128:
            raise ReviewRejected('invalid reviewer signature')
        try:
            token=hashlib.sha256(canonical(review)+bytes.fromhex(signature)).hexdigest()
        except (ValueError,TypeError) as exc:
            raise ReviewRejected('invalid reviewer signature') from exc
        if not isinstance(controller.semantic_key,bytes) or controller.semantic_key!=reviewer_engine.issuer_key:
            raise ReviewRejected('issuer key mismatch')
        with self._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                previous=db.execute('SELECT token,task_id,result FROM approvals WHERE request_id=?',(request_id,)).fetchone()
                if previous:
                    if previous[0]!=token or previous[1]!=task_id:
                        raise ReplayRejected('idempotency key reused with different review')
                    db.execute('COMMIT')
                    return json.loads(previous[2])
                if db.execute('SELECT 1 FROM approvals WHERE token=?',(token,)).fetchone():
                    raise ReplayRejected('signed review already consumed')
                row=db.execute('SELECT revision,body FROM contracts WHERE task_id=?',(task_id,)).fetchone()
                if not row: raise StoreError('task not found')
                if row[0]!=expected_revision: raise ConflictError('stale contract revision')
                data=json.loads(row[1])
                if data['lifecycle']['state']!='DECISION' or data['decision']['status']!='PENDING' or data['evidence']['sufficiency']!='READY':
                    raise ReviewRejected('decision not ready for signed review')
                bundle=reviewer_engine.issue(data,review,signature)
                reviewed=set(bundle['claim_ids'])
                if reviewed!={c['id'] for c in data['evidence']['claims']}:
                    raise ReviewRejected('incomplete reviewed claims')
                for claim in data['evidence']['claims']:
                    claim['status']='VERIFIED'
                check_semantic_gate(data,bundle['certificate'],bundle['signature'],controller.semantic_key)
                data['decision']['status']='APPROVED'
                data['execution']['authorized']=True
                data['lifecycle']['state']='EXECUTION'
                data['lifecycle']['events'].append({'from':'DECISION','to':'EXECUTION','reason':'atomic authenticated approval'})
                data['lifecycle']['revision']=expected_revision+1
                controller._validate(data)
                if inject=='before_commit': raise InjectedFailure('before durable commit')
                encoded=self._encode(data)
                db.execute('UPDATE contracts SET revision=?,body=? WHERE task_id=?',(expected_revision+1,encoded,task_id))
                db.execute('INSERT INTO approvals VALUES (?,?,?,?)',(request_id,token,task_id,encoded))
                db.execute('COMMIT')
            except BaseException:
                db.execute('ROLLBACK')
                raise
        if inject=='after_commit': raise InjectedFailure('response lost after durable commit')
        return copy.deepcopy(data)
