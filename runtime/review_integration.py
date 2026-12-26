"""Trusted-only bridge from signed review to UTC and implementation certificate."""
import hmac
from .trusted_reviewer import ReviewRejected

class TrustedReviewIntegration:
    def __init__(self,controller,reviewer_engine):
        self.controller=controller
        self.engine=reviewer_engine
        if not isinstance(controller.semantic_key,bytes) or not hmac.compare_digest(controller.semantic_key,reviewer_engine.issuer_key):
            raise ReviewRejected('controller and trusted issuer keys differ')

    def accept(self,task_id,expected_revision,review,signature):
        issued={}
        def transform(contract):
            if contract['lifecycle']['state']!='DECISION' or contract['decision']['status']!='PENDING':
                raise ReviewRejected('review requires pending DECISION state')
            bundle=self.engine.issue(contract,review,signature)
            for claim in contract['evidence']['claims']:
                if claim['id'] not in bundle['claim_ids']:
                    raise ReviewRejected('unreviewed claim')
                claim['status']='VERIFIED'
            contract['lifecycle']['revision']+=1
            issued.update(bundle)
            return contract
        updated=self.controller.store.update(task_id,expected_revision,transform,self.controller._validate)
        return {'contract':updated,'certificate':issued['certificate'],'signature':issued['signature']}
