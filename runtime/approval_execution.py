"""One-use authenticated reviewer approval and execution boundary.

The SQLite ledger must be on durable shared storage for one-host deployments.
For distributed deployments replace it with a central transactional service.
"""
import hashlib
import sqlite3
from pathlib import Path
from .trusted_reviewer import canonical, ReviewRejected
from .review_integration import TrustedReviewIntegration
from .semantic_gate import check_semantic_gate

class ReplayRejected(ValueError):
    pass

class ApprovalExecution:
    def __init__(self, controller, reviewer_engine, ledger_path):
        self.controller = controller
        self.bridge = TrustedReviewIntegration(controller, reviewer_engine)
        self.ledger_path = str(Path(ledger_path))
        with self._connect() as db:
            db.execute('CREATE TABLE IF NOT EXISTS consumed (token TEXT PRIMARY KEY, task_id TEXT NOT NULL)')

    def _connect(self):
        db = sqlite3.connect(self.ledger_path, timeout=20, isolation_level=None)
        db.execute('PRAGMA busy_timeout=20000')
        return db

    def _token(self, review, signature):
        return hashlib.sha256(canonical(review) + bytes.fromhex(signature)).hexdigest()

    def _reserve(self, token, task_id):
        with self._connect() as db:
            try:
                db.execute('BEGIN IMMEDIATE')
                db.execute('INSERT INTO consumed(token,task_id) VALUES (?,?)', (token,task_id))
                db.execute('COMMIT')
            except sqlite3.IntegrityError as exc:
                db.execute('ROLLBACK')
                raise ReplayRejected('review already consumed') from exc

    def execute(self, task_id, expected_revision, review, signature):
        if not isinstance(signature, str) or len(signature) != 128:
            raise ReviewRejected('invalid reviewer signature encoding')
        try:
            token = self._token(review, signature)
        except (ValueError, TypeError) as exc:
            raise ReviewRejected('invalid reviewer signature encoding') from exc
        with self._connect() as db:
            if db.execute('SELECT 1 FROM consumed WHERE token=?', (token,)).fetchone():
                raise ReplayRejected('review already consumed')
        accepted = self.bridge.accept(task_id, expected_revision, review, signature)
        contract = accepted['contract']
        certificate, mac = accepted['certificate'], accepted['signature']
        check_semantic_gate(contract, certificate, mac, self.controller.semantic_key)
        self._reserve(token, task_id)
        approved = self.controller.approve(task_id, contract['lifecycle']['revision'],
                                            authorized=True, certificate=certificate, signature=mac)
        return self.controller.transition(task_id, approved['lifecycle']['revision'],
                                          'EXECUTION', 'authenticated reviewer approval',
                                          authorized=True, certificate=certificate, signature=mac)
