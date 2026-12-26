# Atomic Approval-to-Outbox Integration v0.1

`AtomicApprovalOutbox` requires a `RuntimeController` backed by the **same** `AtomicUTCStore` SQLite database as the outbox. `commit(task_id, expected_revision, review, signature, request_id, outbox_key, action)` verifies an Ed25519 reviewer and the issuer HMAC semantic certificate, promotes claims to VERIFIED, transitions UTC to APPROVED/EXECUTION, writes a PENDING outbox action, reserves the signed review token in the legacy approvals table, and persists a response receipt. All writes happen under one `BEGIN IMMEDIATE` transaction and one SQLite COMMIT. `synchronous=FULL` and WAL are inherited from AtomicUTCStore.

Retry with the same request ID, signed review, action and outbox key returns the stored UTC response. A different request ID reusing the same signed operation is rejected. `inject='after_utc_write'` and `inject='after_outbox_write'` force rollback; `inject='after_commit'` models a lost response, recoverable via idempotent retry.

Run: `python -m unittest discover -s tests -p 'test_atomic_approval_outbox.py' -v`.

**Boundary:** This eliminates the gap between UTC approval and outbox insertion **within one SQLite database**, not the gap between outbox dispatch and an external side effect. Workers still deliver at least once and require provider-side idempotency. Do not expose signing keys, `authorized=True` controller methods, or the privileged atomic commit API to untrusted engines. Production identity, multi-host storage, real power-loss testing, and cancellation/revocation remain open.
