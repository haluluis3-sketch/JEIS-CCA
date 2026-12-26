"""UTC state controller with fail-closed semantic authorization gates."""
import copy
import json
from pathlib import Path
from jsonschema import Draft202012Validator
from .contract_store import StoreError, ConflictError
from .semantic_gate import check_semantic_gate, SemanticGateError

TRANSITIONS={
 'INTAKE':{'CONTEXT','BLOCKED'},'CONTEXT':{'RESEARCH','EVIDENCE_GATE','BLOCKED'},
 'RESEARCH':{'EVIDENCE_GATE','CONTEXT','BLOCKED'},'EVIDENCE_GATE':{'RESEARCH','DECISION','BLOCKED'},
 'DECISION':{'EXECUTION','RESEARCH','BLOCKED'},'EXECUTION':{'VERIFICATION','DECISION','BLOCKED'},
 'VERIFICATION':{'REPORT','RESEARCH','DECISION','BLOCKED'},'REPORT':{'COMPLETE','BLOCKED'},
 'BLOCKED':{'CONTEXT','RESEARCH','DECISION'},'COMPLETE':set()}
OWNERS={'DCI':'context','EVE':'evidence','ARDE':'decision'}
class PolicyError(StoreError): pass

class RuntimeController:
    def __init__(self,store,schema_path,*,semantic_key=None):
        self.store=store
        self.semantic_key=semantic_key
        schema=json.loads(Path(schema_path).read_text(encoding='utf-8'))
        Draft202012Validator.check_schema(schema)
        self.validator=Draft202012Validator(schema)

    def _validate(self,data):
        errors=list(self.validator.iter_errors(data))
        if errors: raise PolicyError('schema: '+errors[0].message)
        from scripts.contract_validator import semantic_errors
        problems=semantic_errors(data)
        if problems: raise PolicyError('; '.join(problems))

    def _semantic(self,data,certificate,signature):
        try: check_semantic_gate(data,certificate,signature,self.semantic_key)
        except SemanticGateError as exc: raise PolicyError('semantic gate denied: '+str(exc)) from exc

    def create(self,data): self.store.create(data,self._validate)

    def apply(self,proposal):
        engine=proposal.get('engine')
        if engine not in OWNERS: raise PolicyError('engine cannot mutate UTC')
        field=OWNERS[engine]
        if set(proposal)!={'task_id','base_revision','repository_commit','engine','changes'}:
            raise PolicyError('invalid proposal envelope')
        changes=proposal['changes']
        if not isinstance(changes,dict) or set(changes)!={field}: raise PolicyError('unauthorized field mutation')
        def transform(data):
            if data['context']['source_revision']!=proposal['repository_commit']:
                raise ConflictError('repository revision mismatch')
            if engine=='DCI' and changes[field]['source_revision']!=data['context']['source_revision']:
                raise PolicyError('commit change requires explicit evidence invalidation workflow')
            if engine=='EVE' and any(c['status']=='VERIFIED' for c in changes[field]['claims']):
                raise PolicyError('EVE cannot self-assert VERIFIED semantic claims')
            if engine=='ARDE':
                if data['evidence']['sufficiency']!='READY': raise PolicyError('evidence not READY')
                if changes[field]['status']=='APPROVED': raise PolicyError('ARDE cannot approve itself')
            data[field]=copy.deepcopy(changes[field])
            data['lifecycle']['revision']+=1
            return data
        return self.store.update(proposal['task_id'],proposal['base_revision'],transform,self._validate)

    def transition(self,task_id,revision,target,reason,*,authorized=False,certificate=None,signature=None):
        if not reason: raise PolicyError('transition reason required')
        def transform(data):
            previous=data['lifecycle']['state']
            if target not in TRANSITIONS[previous]: raise PolicyError('illegal state transition')
            if target=='EXECUTION':
                if data['evidence']['sufficiency']!='READY' or data['decision']['status']!='APPROVED' or not authorized:
                    raise PolicyError('execution gate denied')
                self._semantic(data,certificate,signature)
                data['execution']['authorized']=True
            data['lifecycle']['state']=target
            data['lifecycle']['events'].append({'from':previous,'to':target,'reason':reason})
            data['lifecycle']['revision']+=1
            return data
        return self.store.update(task_id,revision,transform,self._validate)

    def approve(self,task_id,revision,*,authorized=False,certificate=None,signature=None):
        if not authorized: raise PolicyError('explicit approval required')
        def transform(data):
            if data['lifecycle']['state']!='DECISION' or data['evidence']['sufficiency']!='READY':
                raise PolicyError('approval gate denied')
            if not data['decision']['strategy']: raise PolicyError('no strategy proposed')
            self._semantic(data,certificate,signature)
            data['decision']['status']='APPROVED'
            data['lifecycle']['revision']+=1
            return data
        return self.store.update(task_id,revision,transform,self._validate)
