"""JEIS offline provenance checks for git content, pinned dependencies and JUnit XML."""
import argparse
import hashlib
import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path, PurePosixPath

SHA = re.compile(r'^[0-9a-fA-F]{40,64}$')
HEX256 = re.compile(r'^[0-9a-fA-F]{64}$')

def digest(raw): return hashlib.sha256(raw).hexdigest()

def inside(root, path):
    root = Path(root).resolve()
    target = (root / path).resolve()
    if not target.is_relative_to(root) or not target.is_file():
        raise ValueError('file missing or outside trusted workspace')
    return target

def git(root, *args):
    result = subprocess.run(['git', '-C', str(root), *args], capture_output=True, timeout=15)
    if result.returncode: raise ValueError('git object lookup failed')
    return result.stdout

def verify_git(root, item):
    rev, path = item['commit'], item['path']
    if not SHA.fullmatch(rev): raise ValueError('invalid full commit SHA')
    pp = PurePosixPath(path)
    if not path or pp.is_absolute() or '..' in pp.parts or ':' in path or '\\' in path:
        raise ValueError('invalid git path')
    resolved = git(root, 'rev-parse', '--verify', rev + '^{commit}').decode().strip()
    if resolved.lower() != rev.lower(): raise ValueError('commit mismatch')
    raw = git(root, 'show', f'{rev}:{path}')
    if digest(raw) != item['sha256'].lower(): raise ValueError('git content digest mismatch')
    return {'commit': resolved, 'path': path, 'sha256': digest(raw)}

def verify_dependency(root, item):
    lock = inside(root, item['lockfile'])
    raw = lock.read_bytes()
    if digest(raw) != item['sha256'].lower(): raise ValueError('lockfile digest mismatch')
    version = json.loads(raw)['dependencies'][item['name']]
    if not isinstance(version, str) or not version or version != item['version'] or any(x in version for x in '^~*<>| '):
        raise ValueError('dependency is not exactly pinned to expected version')
    return {'name': item['name'], 'version': version, 'lockfile': item['lockfile']}

def verify_test(root, item):
    raw = inside(root, item['report']).read_bytes()
    if digest(raw) != item['sha256'].lower(): raise ValueError('test report digest mismatch')
    tree = ET.fromstring(raw)
    suites = [tree] if tree.tag == 'testsuite' else list(tree) if tree.tag == 'testsuites' else []
    if not suites or any(s.tag != 'testsuite' for s in suites): raise ValueError('expected JUnit XML')
    cases = [c for suite in suites for c in suite.findall('testcase')]
    if not cases: raise ValueError('empty test report')
    if any(c.find('failure') is not None or c.find('error') is not None or c.find('skipped') is not None for c in cases):
        raise ValueError('test case failed, errored or skipped')
    for suite in suites:
        if any(int(suite.attrib.get(k, '0')) for k in ('failures','errors','skipped')):
            raise ValueError('suite summary reports failure, error or skip')
    return {'report': item['report'], 'passed_cases': len(cases), 'sha256': digest(raw)}

def validate(manifest, root):
    if not isinstance(manifest, dict) or manifest.get('version') != 1 or not isinstance(manifest.get('records'), list) or not manifest['records']:
        return {'valid': False, 'results': [], 'errors': ['invalid or empty manifest']}
    results, errors = [], []
    handlers = {'git_blob': verify_git, 'dependency': verify_dependency, 'test_report': verify_test}
    for index, item in enumerate(manifest['records']):
        try:
            if not isinstance(item, dict) or item.get('type') not in handlers: raise ValueError('unknown record type')
            if not isinstance(item.get('sha256'), str) or not HEX256.fullmatch(item['sha256']): raise ValueError('invalid sha256')
            result = handlers[item['type']](root, item)
            results.append({'index': index, 'type': item['type'], 'verified': result})
        except (KeyError, ValueError, TypeError, OSError, ET.ParseError, subprocess.TimeoutExpired) as exc:
            errors.append({'index': index, 'error': str(exc)})
    return {'valid': not errors, 'results': results, 'errors': errors}

def main():
    p = argparse.ArgumentParser(description='Verify local JEIS provenance manifest')
    p.add_argument('manifest', type=Path)
    p.add_argument('--workspace', type=Path, default=Path('.'))
    args = p.parse_args()
    try: result = validate(json.loads(args.manifest.read_text()), args.workspace.resolve())
    except (OSError, ValueError) as exc: result = {'valid': False, 'results': [], 'errors': [str(exc)]}
    print(json.dumps(result, indent=2))
    return 0 if result['valid'] else 1

if __name__ == '__main__': sys.exit(main())
