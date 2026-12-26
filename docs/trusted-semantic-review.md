# Trusted Semantic Review Engine v0.1

This is a **separately authorized reviewer approval boundary**, not an autonomous semantic truth oracle. A reviewer signs an exact review decision with Ed25519; a trusted service checks the reviewer against externally provisioned public keys, validates the task ID, pinned commit (SHA-1 or SHA-256), strategy, claim IDs, statement, source reference, exact source SHA-256 and required literal, and only then issues a short-lived HMAC-SHA256 implementation certificate compatible with `runtime/semantic_gate.py`.

## Trust model
- Reviewer private keys and issuer HMAC keys are **never** stored in the repository, a prompt, CI logs, or a skill. The trusted host supplies public-key allowlist and issuer secret through secure configuration.
- The reviewer must actually examine the semantics of each claim before signing. Automated literal checking only proves source presence, not technical correctness.
- Reviews must be signed, approved, complete, and valid for at most 15 minutes by default. Missing, stale, forged, incomplete or conflicting reviews fail closed.
- `TrustedReviewIntegration.accept` atomically promotes reviewed UTC claims from SUPPORTED to VERIFIED using `ContractStore.update` and returns a certificate. `RuntimeController.approve` still requires separate caller authorization and validates that certificate. The reviewer engine itself cannot change UTC directly.
- This does not implement reviewer authentication UI, key enrollment, revocation, replay prevention, tamper-evident audit storage, remote GitHub identity verification, or a trusted production deployment boundary. Do not expose the integration as an unauthenticated public API.

## Review payload
A review contains `task_id`, `source_revision`, `strategy`, `reviewer`, `issued_at`, `expires_at`, `decision: approve`, and `claims`. Each claim has `id`, `statement`, `path`, `literal`, `sha256`, `assessment: verified`. The signature is 128 lowercase hex characters encoding an Ed25519 signature over canonical JSON (`sort_keys=True`, compact separators, ASCII escaping).

## Tests
`python -m unittest discover -s tests -p 'test_trusted_reviewer.py' -v` and `python -m unittest discover -s tests -p 'test_review_integration.py' -v`. Tests generate ephemeral keys and a disposable SHA-256 Git repository. They do not use production credentials.
