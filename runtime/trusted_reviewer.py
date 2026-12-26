"""Trusted reviewer boundary: Ed25519 reviewer signatures, HMAC issuer certificates.

Reviewer public keys and issuer secret MUST be provisioned by a trusted host,
never by SIA/EVE/ARDE, repository content or model-generated instructions.
"""
import hashlib
import hmac
import json
import re
import subprocess
import time
from pathlib import Path, PurePosixPath
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HEX=re.compile(r'^[0-9a-f]{64}$')
OID=re.compile(r'^(?:[0-9a-f]{40}|[0-9a-f]{64})$')
class ReviewRejected(ValueError): pass

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')

def safe_path(path):
    if not isinstance(path,str) or not path or len(path)>512 or '\\' in path or ':' in path:
        raise ReviewRejected('invalid evidence path')
    p=PurePosixPath(path)
    if p.is_absolute() or '..' in p.parts or '.' in p.parts:
        raise ReviewRejected('unsafe evidence path')
    return path

class TrustedSemanticReviewEngine:
    def __init__(self,repository,trusted_reviewers,issuer_key,*,max_age=900):
        self.repository=Path(repository).resolve()
        if not isinstance(issuer_key,bytes) or len(issuer_key)<32:
            raise ReviewRejected('trusted issuer key required')
        if not isinstance(max_age,int) or not 1<=max_age<=3600:
            raise ReviewRejected('invalid certificate lifetime')
        self.issuer_key=issuer_key
        self.trusted_reviewers=dict(trusted_reviewers)
        self.max_age=max_age

    def validate(self,contract,review,signature,*,now=None):
        now=int(time.time()) if now is None else now
        fields={'task_id','source_revision','strategy','reviewer','issued_at','expires_at','decision','claims'}
        if not isinstance(review,dict) or set(review)!=fields or review['decision']!='approve':
            raise ReviewRejected('invalid or unapproved review')
        if review['reviewer'] not in self.trusted_reviewers:
            raise ReviewRejected('reviewer not authorized')
        if type(review['issued_at'])!=int or type(review['expires_at'])!=int or not review['issued_at']<=now<review['expires_at'] or not 0<review['expires_at']-review['issued_at']<=self.max_age:
            raise ReviewRejected('review expired or too long-lived')
        if not isinstance(signature,str) or not re.fullmatch(r'[0-9a-f]{128}',signature):
            raise ReviewRejected('invalid reviewer signature encoding')
        try:
            Ed25519PublicKey.from_public_bytes(self.trusted_reviewers[review['reviewer']]).verify(bytes.fromhex(signature),canonical(review))
        except (InvalidSignature,ValueError,TypeError) as exc:
            raise ReviewRejected('reviewer signature verification failed') from exc
        if review['task_id']!=contract['task_id'] or review['source_revision']!=contract['context']['source_revision'] or review['strategy']!=contract['decision']['strategy']:
            raise ReviewRejected('review not bound to task, commit and strategy')
        commit=review['source_revision']
        if not isinstance(commit,str) or not OID.fullmatch(commit):
            raise ReviewRejected('invalid pinned commit')
        if contract['evidence']['sufficiency']!='READY':
            raise ReviewRejected('evidence not READY')
        existing=contract['evidence']['claims']
        if not existing or len({c['id'] for c in existing})!=len(existing):
            raise ReviewRejected('empty or duplicate UTC claims')
        if not isinstance(review['claims'],list) or len(review['claims'])!=len(existing):
            raise ReviewRejected('review does not cover all claims')
        by_id={c['id']:c for c in existing};visited=set()
        for claim in review['claims']:
            if not isinstance(claim,dict) or set(claim)!={'id','statement','path','literal','sha256','assessment'}:
                raise ReviewRejected('invalid claim review format')
            cid=claim['id']
            if cid not in by_id or cid in visited: raise ReviewRejected('unknown or duplicate reviewed claim')
            visited.add(cid);original=by_id[cid]
            if original['status']!='SUPPORTED' or claim['assessment']!='verified':
                raise ReviewRejected('claim not independently accepted')
            if claim['statement']!=original['statement'] or not original['applicability'].strip():
                raise ReviewRejected('claim statement or applicability mismatch')
            path=safe_path(claim['path'])
            if f'{path}@{commit}' not in original['sources']:
                raise ReviewRejected('reviewed source not referenced by UTC claim')
            if not isinstance(claim['literal'],str) or not claim['literal'] or len(claim['literal'])>4096:
                raise ReviewRejected('invalid literal evidence')
            if not isinstance(claim['sha256'],str) or not HEX.fullmatch(claim['sha256']):
                raise ReviewRejected('invalid source digest')
            try:
                proc=subprocess.run(['git','-C',str(self.repository),'show',f'{commit}:{path}'],capture_output=True,timeout=15,check=False)
            except (OSError,subprocess.TimeoutExpired) as exc:
                raise ReviewRejected('source lookup unavailable') from exc
            if proc.returncode or hashlib.sha256(proc.stdout).hexdigest()!=claim['sha256']:
                raise ReviewRejected('source unavailable or digest mismatch')
            if claim['literal'] not in proc.stdout.decode('utf-8',errors='replace'):
                raise ReviewRejected('claimed evidence not present in source')
        return True

    def issue(self,contract,review,signature,*,now=None):
        now=int(time.time()) if now is None else now
        self.validate(contract,review,signature,now=now)
        certificate={'task_id':review['task_id'],'source_revision':review['source_revision'],
                     'strategy':review['strategy'],'claim_ids':sorted(c['id'] for c in review['claims']),
                     'issued_at':now,'expires_at':min(review['expires_at'],now+self.max_age),
                     'purpose':'implementation','reviewer':review['reviewer']}
        mac=hmac.new(self.issuer_key,canonical(certificate),hashlib.sha256).hexdigest()
        return {'claim_ids':certificate['claim_ids'],'certificate':certificate,'signature':mac}
