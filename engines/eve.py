"""EVE v0.1: deterministic source integrity and literal-observation checks."""
import hashlib
import subprocess
from pathlib import Path

class EVEError(Exception): pass

class EvidenceValidator:
    def __init__(self, repository):
        self.repository = Path(repository).resolve()

    def _blob(self, commit, path):
        try:
            proc = subprocess.run(['git','-C',str(self.repository),'show',f'{commit}:{path}'],capture_output=True,timeout=15,check=False)
        except (OSError,subprocess.TimeoutExpired) as exc:
            raise EVEError('git lookup unavailable') from exc
        if proc.returncode: raise EVEError('git source unavailable')
        return proc.stdout

    def evaluate(self, sia_result, requirements):
        if sia_result.get('engine') != 'SIA' or not isinstance(requirements,list) or not requirements:
            raise EVEError('invalid SIA envelope or empty requirements')
        verified={}
        for c in sia_result.get('candidates',[]):
            if c.get('status')!='CANDIDATE_UNVERIFIED' or c.get('commit')!=sia_result.get('repository_commit'):
                raise EVEError('candidate revision or status mismatch')
            key=c.get('path')
            if not isinstance(key,str) or key in verified: raise EVEError('duplicate or invalid candidate')
            raw=self._blob(c['commit'],key)
            if hashlib.sha256(raw).hexdigest()!=c.get('sha256') or len(raw)!=c.get('size'):
                raise EVEError('source integrity mismatch')
            if raw.decode('utf-8',errors='replace')!=c.get('content'):
                raise EVEError('source content mismatch')
            if c.get('blob_oid'):
                try:
                    blob=subprocess.run(['git','-C',str(self.repository),'hash-object','--stdin'],input=raw,capture_output=True,timeout=15)
                except (OSError,subprocess.TimeoutExpired) as exc:
                    raise EVEError('git blob check unavailable') from exc
                if blob.returncode or blob.stdout.decode().strip()!=c['blob_oid']:
                    raise EVEError('git blob OID mismatch')
            verified[key]=c
        claims=[];groups={};seen=set()
        for req in requirements:
            rid=req.get('id')
            if not isinstance(rid,str) or not rid or rid in seen: raise EVEError('duplicate or invalid requirement ID')
            seen.add(rid)
            path,needle=req.get('path'),req.get('literal')
            if not isinstance(needle,str) or not needle or len(needle)>4096: raise EVEError('invalid literal')
            polarity=req.get('polarity','supports')
            if polarity not in ('supports','refutes'): raise EVEError('invalid polarity')
            found=path in verified and needle in verified[path]['content']
            claims.append({'id':rid,'statement':f'Source {path} contains literal {needle!r}',
                           'status':'SUPPORTED' if found else 'UNVERIFIED',
                           'sources':[f"{path}@{sia_result['repository_commit']}"] if found else [],
                           'applicability':req.get('scope','target commit')})
            if found:
                groups.setdefault((req.get('proposition',rid),req.get('scope','target commit')),set()).add(polarity)
        conflicted={key for key,values in groups.items() if len(values)>1}
        for req,claim in zip(requirements,claims):
            if (req.get('proposition',req['id']),req.get('scope','target commit')) in conflicted and claim['status']=='SUPPORTED':
                claim['status']='CONTRADICTED'
        sufficient=all(c['status']=='SUPPORTED' for c in claims) and not conflicted
        return {'task_id':sia_result['task_id'],'base_revision':sia_result['base_revision'],
                'repository_commit':sia_result['repository_commit'],'engine':'EVE',
                'changes':{'evidence':{'claims':claims,'sufficiency':'READY' if sufficient else 'INVESTIGATE'}},
                'contradictions':[{'proposition':p,'scope':s} for p,s in sorted(conflicted)]}
