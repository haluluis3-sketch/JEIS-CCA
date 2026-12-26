import hashlib
import hmac
import json
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from runtime.semantic_gate import check_semantic_gate,SemanticGateError
KEY=b'k'*32
NOW=1000

def data():
    contract={'task_id':'T1','context':{'source_revision':'a'*64},'decision':{'strategy':'fix'},'evidence':{'sufficiency':'READY','claims':[{'id':'C1','status':'VERIFIED','sources':['trusted:1'],'applicability':'target'}]}}
    cert={'task_id':'T1','source_revision':'a'*64,'strategy':'fix','claim_ids':['C1'],'issued_at':900,'expires_at':1200,'purpose':'implementation','reviewer':'trusted-reviewer'}
    return contract,cert

def sign(cert):return hmac.new(KEY,json.dumps(cert,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode(),hashlib.sha256).hexdigest()
class Tests(unittest.TestCase):
    def test_valid(self):
        c,t=data();self.assertTrue(check_semantic_gate(c,t,sign(t),KEY,NOW))
    def test_literal_supported_not_enough(self):
        c,t=data();c['evidence']['claims'][0]['status']='SUPPORTED'
        with self.assertRaises(SemanticGateError):check_semantic_gate(c,t,sign(t),KEY,NOW)
    def test_tampered_signature(self):
        c,t=data();t['strategy']='different'
        with self.assertRaises(SemanticGateError):check_semantic_gate(c,t,sign(data()[1]),KEY,NOW)
    def test_wrong_commit(self):
        c,t=data();c['context']['source_revision']='b'*64
        with self.assertRaises(SemanticGateError):check_semantic_gate(c,t,sign(t),KEY,NOW)
    def test_expired(self):
        c,t=data()
        with self.assertRaises(SemanticGateError):check_semantic_gate(c,t,sign(t),KEY,1300)
    def test_missing_key(self):
        c,t=data()
        with self.assertRaises(SemanticGateError):check_semantic_gate(c,t,sign(t),b'',NOW)
    def test_unverified_claim(self):
        c,t=data();c['evidence']['claims'].append({'id':'C2','status':'UNVERIFIED','sources':[],'applicability':''})
        with self.assertRaises(SemanticGateError):check_semantic_gate(c,t,sign(t),KEY,NOW)
    def test_wrong_purpose(self):
        c,t=data();t['purpose']='research'
        with self.assertRaises(SemanticGateError):check_semantic_gate(c,t,sign(t),KEY,NOW)
