"""Run unittest and emit a CI-bound JUnit report and UTC evidence metadata."""
import hashlib
import json
import os
import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

root=Path(__file__).resolve().parents[1]
output=root/'ci-evidence'
output.mkdir(exist_ok=True)
suite=unittest.defaultTestLoader.discover(str(root/'tests'),pattern='test_*.py')
result=unittest.TextTestRunner(verbosity=2).run(suite)
count=result.testsRun
failures=len(result.failures)
errors=len(result.errors)
skips=len(result.skipped)
xml=ET.Element('testsuite',{'tests':str(count),'failures':str(failures),'errors':str(errors),'skipped':str(skips)})
for i in range(max(0,count-failures-errors-skips)):
    ET.SubElement(xml,'testcase',{'name':f'passed-{i+1}'})
for name,items in [('failure',result.failures),('error',result.errors)]:
    for case,detail in items:
        node=ET.SubElement(xml,'testcase',{'name':str(case)})
        ET.SubElement(node,name).text=detail
for case,reason in result.skipped:
    node=ET.SubElement(xml,'testcase',{'name':str(case)})
    ET.SubElement(node,'skipped').text=reason
raw=ET.tostring(xml,encoding='utf-8',xml_declaration=True)
(output/'tests.xml').write_bytes(raw)
sha=os.environ.get('JEIS_SOURCE_SHA',os.environ.get('GITHUB_SHA',''))
metadata={'version':1,'repository':os.environ.get('GITHUB_REPOSITORY',''), 'commit':sha,
          'run_id':int(os.environ.get('GITHUB_RUN_ID','0')),'conclusion':'success' if result.wasSuccessful() and count>0 and skips==0 else 'failure',
          'tests_run':count,'report_sha256':hashlib.sha256(raw).hexdigest()}
(output/'ci-evidence.json').write_text(json.dumps(metadata,indent=2)+'\n')
utc=json.loads((root/'tests/fixtures/task-contract.example.json').read_text())
utc['context']['source_revision']=sha
(output/'utc-bound.json').write_text(json.dumps(utc,indent=2)+'\n')
sys.exit(0 if metadata['conclusion']=='success' else 1)
