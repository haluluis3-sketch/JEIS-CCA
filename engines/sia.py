"""SIA v0.1: read-only, revision-pinned repository evidence candidates."""
from __future__ import annotations
import hashlib
import re
import subprocess
from pathlib import Path, PurePosixPath

OID = re.compile(r'^(?:[0-9a-f]{40}|[0-9a-f]{64})$')

class SIAError(Exception):
    pass

def _git(repo: Path, *args: str) -> bytes:
    try:
        result = subprocess.run(['git', '-C', str(repo), *args], capture_output=True, timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SIAError('git operation unavailable') from exc
    if result.returncode:
        raise SIAError('git object lookup failed')
    return result.stdout

def _path(path: str) -> str:
    if not isinstance(path, str) or not path or len(path) > 512 or '\\' in path or ':' in path:
        raise SIAError('invalid source path')
    pp = PurePosixPath(path)
    if pp.is_absolute() or any(p in ('.', '..', '') for p in pp.parts):
        raise SIAError('unsafe source path')
    return path

class ReadOnlySIA:
    """Reads only git objects at a fixed commit; does not write UTC or execute project code."""
    def __init__(self, repository: str | Path, *, max_files: int = 12, max_bytes: int = 65536):
        self.repository = Path(repository).resolve()
        self.max_files = max_files
        self.max_bytes = max_bytes
        if not (1 <= max_files <= 100 and 1 <= max_bytes <= 1048576):
            raise ValueError('invalid research budget')

    def collect(self, contract: dict, paths: list[str]) -> dict:
        if not isinstance(contract, dict) or not isinstance(paths, list):
            raise SIAError('invalid input')
        revision = contract.get('context', {}).get('source_revision')
        if not isinstance(revision, str) or not OID.fullmatch(revision):
            raise SIAError('full pinned commit required')
        if len(paths) > self.max_files or len(set(paths)) != len(paths):
            raise SIAError('file budget exceeded or duplicate path')
        actual = _git(self.repository, 'rev-parse', '--verify', revision + '^{commit}').decode().strip()
        if actual != revision:
            raise SIAError('commit resolution mismatch')
        candidates = []
        for name in paths:
            name = _path(name)
            entry = _git(self.repository, 'ls-tree', revision, '--', name).decode(errors='replace').strip()
            if not entry:
                raise SIAError('source not found at pinned commit')
            fields = entry.split(None, 3)
            if len(fields) != 4 or fields[0] not in ('100644', '100755') or fields[1] != 'blob' or fields[3] != name:
                raise SIAError('unsupported source type')
            raw = _git(self.repository, 'show', revision + ':' + name)
            if len(raw) > self.max_bytes:
                raise SIAError('source exceeds byte budget')
            candidates.append({'path': name, 'commit': revision, 'blob_oid': fields[2],
                               'sha256': hashlib.sha256(raw).hexdigest(), 'size': len(raw),
                               'content': raw.decode('utf-8', errors='replace'),
                               'status': 'CANDIDATE_UNVERIFIED'})
        return {'task_id': contract['task_id'], 'base_revision': contract['lifecycle']['revision'],
                'repository_commit': revision, 'engine': 'SIA', 'candidates': candidates}
