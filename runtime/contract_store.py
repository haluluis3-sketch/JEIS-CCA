"""Atomic file-backed UTC storage with revision checks and process locks."""
import copy
import fcntl
import json
import os
import tempfile
from contextlib import contextmanager
from pathlib import Path

class StoreError(Exception): pass
class ConflictError(StoreError): pass

class ContractStore:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)

    def _paths(self, task_id):
        if not task_id or not all(c.isalnum() or c in '-_' for c in task_id):
            raise StoreError('invalid task ID')
        return self.directory / (task_id + '.json'), self.directory / (task_id + '.lock')

    @contextmanager
    def _lock(self, lockfile):
        with open(lockfile, 'a+b') as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            try: yield
            finally: fcntl.flock(handle, fcntl.LOCK_UN)

    def read(self, task_id):
        path, lock = self._paths(task_id)
        with self._lock(lock):
            if not path.exists(): raise StoreError('task not found')
            return json.loads(path.read_text(encoding='utf-8'))

    def create(self, data, validate):
        path, lock = self._paths(data['task_id'])
        validate(data)
        with self._lock(lock):
            if path.exists(): raise ConflictError('task already exists')
            self._write(path, data)

    def update(self, task_id, expected_revision, transform, validate):
        path, lock = self._paths(task_id)
        with self._lock(lock):
            if not path.exists(): raise StoreError('task not found')
            original = json.loads(path.read_text(encoding='utf-8'))
            if original['lifecycle']['revision'] != expected_revision:
                raise ConflictError('stale contract revision')
            updated = transform(copy.deepcopy(original))
            if updated['task_id'] != task_id: raise StoreError('task identity changed')
            if updated['lifecycle']['revision'] != expected_revision + 1:
                raise StoreError('revision must increment once')
            validate(updated)
            self._write(path, updated)
            return copy.deepcopy(updated)

    @staticmethod
    def _write(path, data):
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.utc-', suffix='.tmp')
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as out:
                json.dump(data, out, indent=2, ensure_ascii=False)
                out.write('\n')
                out.flush()
                os.fsync(out.fileno())
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp): os.unlink(tmp)
