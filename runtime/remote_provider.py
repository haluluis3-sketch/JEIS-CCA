"""Separate-database remote provider reference protocol, not a network service."""
import hashlib
import json
import sqlite3
import time
from pathlib import Path
from cryptography.exceptions import InvalidSignature

class RemoteRejected(ValueError): pass

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()

def sign_message(private_key,message):
    return {'body':message,'signature':private_key.sign(canonical(message)).hex()}

def verify_message(public_key,envelope):
    if not isinstance(envelope,dict) or set(envelope)!={'body','signature'}:raise RemoteRejected('invalid envelope')
    try:public_key.verify(bytes.fromhex(envelope['signature']),canonical(envelope['body']))
    except (InvalidSignature,ValueError,TypeError) as exc:raise RemoteRejected('invalid signature') from exc
    return envelope['body']

class RemoteProvider:
    def __init__(self,database,trusted_public_key,*,audience,max_sync_age=30):
        self.path=str(Path(database));self.key=trusted_public_key
        self.audience=audience;self.max_sync_age=max_sync_age
        if max_sync_age<=0:raise ValueError('invalid sync policy')
        with self._connect() as db:
            db.execute('CREATE TABLE IF NOT EXISTS revocation_sync (singleton INTEGER PRIMARY KEY CHECK(singleton=1), epoch INTEGER NOT NULL, issued INTEGER NOT NULL, expires INTEGER NOT NULL, revoked TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS remote_effects (key TEXT PRIMARY KEY, generation INTEGER NOT NULL, payload TEXT NOT NULL, result TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS remote_fences (key TEXT PRIMARY KEY, generation INTEGER NOT NULL)')

    def _connect(self):
        db=sqlite3.connect(self.path,timeout=20,isolation_level=None)
        db.execute('PRAGMA journal_mode=WAL');db.execute('PRAGMA synchronous=FULL')
        return db

    def synchronize(self,envelope,*,now=None):
        now=int(time.time()) if now is None else now
        data=verify_message(self.key,envelope)
        if set(data)!={'type','audience','epoch','issued','expires','revoked'} or data['type']!='revocations' or data['audience']!=self.audience:raise RemoteRejected('wrong revocation scope')
        if (type(data['epoch']) is not int or data['epoch']<1 or type(data['issued']) is not int or type(data['expires']) is not int or not data['issued']<=now<data['expires'] or data['expires']-data['issued']>self.max_sync_age or not isinstance(data['revoked'],list) or any(not isinstance(x,str) or not x for x in data['revoked'])):raise RemoteRejected('stale or malformed revocation snapshot')
        with self._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                row=db.execute('SELECT epoch FROM revocation_sync WHERE singleton=1').fetchone()
                if row and data['epoch']<=row[0]:raise RemoteRejected('revocation epoch replay')
                db.execute('INSERT INTO revocation_sync VALUES (1,?,?,?,?) ON CONFLICT(singleton) DO UPDATE SET epoch=excluded.epoch,issued=excluded.issued,expires=excluded.expires,revoked=excluded.revoked',(data['epoch'],data['issued'],data['expires'],canonical(data['revoked']).decode()))
                db.execute('COMMIT')
            except BaseException:
                db.execute('ROLLBACK');raise

    def execute(self,envelope,*,now=None,inject=None):
        now=int(time.time()) if now is None else now
        cap=verify_message(self.key,envelope)
        required={'type','audience','task_id','source_revision','strategy','idempotency_key','generation','action','issued','expires','revocation_epoch'}
        if set(cap)!=required or cap['type']!='execution' or cap['audience']!=self.audience:raise RemoteRejected('wrong capability scope')
        if (type(cap['generation']) is not int or cap['generation']<1 or type(cap['revocation_epoch']) is not int or type(cap['issued']) is not int or type(cap['expires']) is not int or not cap['issued']<=now<cap['expires'] or cap['expires']-cap['issued']>self.max_sync_age or not isinstance(cap['idempotency_key'],str) or not cap['idempotency_key'] or not isinstance(cap['task_id'],str) or not cap['task_id'] or not isinstance(cap['action'],dict) or set(cap['action'])!={'kind','parameters'}):raise RemoteRejected('invalid capability')
        payload=canonical(cap['action']).decode()
        with self._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                sync=db.execute('SELECT epoch,expires,revoked FROM revocation_sync WHERE singleton=1').fetchone()
                if not sync or sync[1]<=now or sync[0]!=cap['revocation_epoch']:raise RemoteRejected('revocation state stale or epoch mismatch')
                if cap['task_id'] in json.loads(sync[2]):raise RemoteRejected('authorization revoked')
                key=cap['idempotency_key'];generation=cap['generation']
                fence=db.execute('SELECT generation FROM remote_fences WHERE key=?',(key,)).fetchone()
                if fence and generation<fence[0]:raise RemoteRejected('stale fencing generation')
                prior=db.execute('SELECT generation,payload,result FROM remote_effects WHERE key=?',(key,)).fetchone()
                if prior:
                    if prior[1]!=payload:raise RemoteRejected('idempotency collision')
                    db.execute('COMMIT');return json.loads(prior[2])
                db.execute('INSERT INTO remote_fences VALUES (?,?) ON CONFLICT(key) DO UPDATE SET generation=excluded.generation',(key,generation))
                result={'accepted':True,'kind':cap['action']['kind']}
                db.execute('INSERT INTO remote_effects VALUES (?,?,?,?)',(key,generation,payload,canonical(result).decode()))
                if inject=='before_commit':raise RuntimeError('provider crash before commit')
                db.execute('COMMIT')
            except BaseException:
                db.execute('ROLLBACK');raise
        if inject=='after_commit':raise RuntimeError('provider response lost')
        return result

class ImmutableAnchorSink:
    """Requires a caller-supplied independently enforced write-once put_once."""
    def __init__(self,put_once):self.put_once=put_once
    def publish(self,signed_checkpoint):
        body=canonical(signed_checkpoint)
        digest=hashlib.sha256(body).hexdigest()
        self.put_once(digest,body)
        return digest
