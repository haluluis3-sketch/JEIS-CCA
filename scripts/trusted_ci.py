"""Bind CI evidence to UTC; optionally verify GitHub-signed artifact attestation."""
import argparse
import hashlib
import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

SHA = re.compile(r'^[0-9a-f]{40,64}$')
HEX = re.compile(r'^[0-9a-f]{64}$')

def bind(utc, evidence, report_bytes, *, require_attestation=False, attested=False):
    errors=[]
    if evidence.get('version') != 1 or not SHA.fullmatch(str(evidence.get('commit',''))): errors.append('invalid CI commit')
    if evidence.get('conclusion') != 'success' or not isinstance(evidence.get('tests_run'),int) or evidence['tests_run'] <= 0:
        errors.append('CI did not report passing executed tests')
    if not HEX.fullmatch(str(evidence.get('report_sha256',''))) or hashlib.sha256(report_bytes).hexdigest() != evidence.get('report_sha256'):
        errors.append('test report digest mismatch')
    try:
        tree=ET.fromstring(report_bytes)
        suites=[tree] if tree.tag=='testsuite' else list(tree) if tree.tag=='testsuites' else []
        if not suites or any(s.tag!='testsuite' for s in suites): raise ValueError('invalid JUnit root')
        cases=[c for s in suites for c in s.findall('testcase')]
        if not cases or len(cases)!=evidence.get('tests_run'): raise ValueError('JUnit test count mismatch')
        if any(c.find(k) is not None for c in cases for k in ('failure','error','skipped')): raise ValueError('JUnit contains failed, errored or skipped tests')
        if any(int(s.attrib.get(k,'0')) for s in suites for k in ('failures','errors','skipped')): raise ValueError('JUnit summary reports failed, errored or skipped tests')
    except (ET.ParseError,ValueError,TypeError) as exc:
        errors.append('invalid test report: '+str(exc))
    if not evidence.get('repository') or not isinstance(evidence.get('run_id'),int) or evidence['run_id'] <= 0: errors.append('missing CI identity')
    if utc.get('context',{}).get('source_revision') != evidence.get('commit'): errors.append('UTC commit does not match CI commit')
    if require_attestation and not attested: errors.append('signed GitHub attestation not verified')
    return errors

def verify_attestation(path, repository, workflow):
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',repository): return False
    if not workflow.startswith('.github/workflows/') or '..' in workflow: return False
    try:
        p=subprocess.run(['gh','attestation','verify',str(path),'--repo',repository,'--signer-workflow',repository+'/'+workflow],capture_output=True,timeout=45)
        return p.returncode==0
    except (OSError,subprocess.TimeoutExpired): return False

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--utc',required=True,type=Path)
    p.add_argument('--evidence',required=True,type=Path)
    p.add_argument('--report',required=True,type=Path)
    p.add_argument('--require-attestation',action='store_true')
    p.add_argument('--workflow',default='.github/workflows/trusted-ci.yml')
    args=p.parse_args()
    try:
        utc=json.loads(args.utc.read_text()); evidence=json.loads(args.evidence.read_text())
        attested=verify_attestation(args.report,evidence['repository'],args.workflow) if args.require_attestation else False
        errors=bind(utc,evidence,args.report.read_bytes(),require_attestation=args.require_attestation,attested=attested)
    except (OSError,ValueError,KeyError) as exc: errors=[str(exc)]
    print(json.dumps({'valid':not errors,'errors':errors},indent=2))
    return 0 if not errors else 1
if __name__=='__main__': sys.exit(main())
