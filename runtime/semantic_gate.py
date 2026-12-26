"""Fail-closed semantic approval certificate verification.

Certificates must be issued by a separately trusted review service, never SIA/EVE/ARDE.
"""
import hashlib
import hmac
import json
import re
import time

class SemanticGateError(ValueError): pass

def check_semantic_gate(contract, certificate, signature, secret, now=None):
    if not isinstance(secret,bytes) or len(secret)<32: raise SemanticGateError('trusted signing key unavailable')
    if not isinstance(certificate,dict) or not isinstance(signature,str) or not re.fullmatch(r'[0-9a-f]{64}',signature):
        raise SemanticGateError('invalid certificate or signature')
    payload=json.dumps(certificate,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
    if not hmac.compare_digest(signature,hmac.new(secret,payload,hashlib.sha256).hexdigest()):
        raise SemanticGateError('semantic certificate signature invalid')
    required={'task_id','source_revision','strategy','claim_ids','issued_at','expires_at','purpose','reviewer'}
    if set(certificate)!=required or certificate['purpose']!='implementation' or not certificate['reviewer']:
        raise SemanticGateError('invalid certificate scope')
    current=int(time.time()) if now is None else now
    start,end=certificate['issued_at'],certificate['expires_at']
    if type(start)!=int or type(end)!=int or not start<=current<end or end-start>3600:
        raise SemanticGateError('certificate expired or invalid')
    if certificate['task_id']!=contract['task_id'] or certificate['source_revision']!=contract['context']['source_revision'] or certificate['strategy']!=contract['decision']['strategy']:
        raise SemanticGateError('certificate not bound to current task, commit and strategy')
    claims=contract['evidence']['claims']
    verified={c['id'] for c in claims if c['status']=='VERIFIED' and c['sources'] and c['applicability'].strip()}
    all_ids={c['id'] for c in claims}
    ids=certificate['claim_ids']
    if not isinstance(ids,list) or not verified or verified!=all_ids or set(ids)!=verified or len(ids)!=len(verified):
        raise SemanticGateError('all decision evidence must be independently VERIFIED')
    if contract['evidence']['sufficiency']!='READY': raise SemanticGateError('evidence not READY')
    return True
