# External Execution Trust Boundary v0.1

`FencedSQLiteProvider` is a **reference provider**, not a GitHub/cloud production adapter. It performs revocation, lease expiry, payload binding, fencing generation, and persistent idempotency checks within the same `BEGIN IMMEDIATE` transaction that commits the simulated external effect. This closes the preflight-to-effect race for this **shared SQLite trust domain only**. A real external provider must enforce equivalent checks inside its own trusted effect-commit transaction; a separate HTTP preflight is not sufficient. Existing effects are not undone on revocation.

`AuditAnchor` issues an HMAC-SHA256 checkpoint over the latest audit sequence and digest and verifies the retained audit prefix. The signing key must be provisioned independently of the runtime and must never be committed. **External publication and immutable custody are not implemented**: the caller must deliver the checkpoint to independent WORM/object-lock storage or a separate trusted transparency service. Local HMAC alone does not protect against deletion of all records and anchors.

Tests: `python -m unittest discover -s tests -p 'test_external_trust.py' -v`. Includes stale fencing, revocation after claim, provider crash before/after commit, deduplication, and audit tampering. No claim of real remote-provider fencing, immutable storage, or production readiness.
