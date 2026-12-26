# JEIS Two-Phase Decision Protocol v0.1

The original dependency cycle was: ARDE required VERIFIED evidence to propose PENDING; TrustedReviewIntegration required PENDING to promote SUPPORTED evidence to VERIFIED. This prevented the natural SIA -> EVE -> ARDE -> reviewer path.

**Phase 1 (non-executable proposal):** EVE collects literal SUPPORTED claims at a pinned Git commit and sets READY. After UTC transitions to DECISION, `engines.arde_two_phase.propose_provisional` ranks candidate strategies using declared hard/soft checks, risks and complexity, and writes only a PENDING (or BLOCKED) decision through RuntimeController. It does **not** promote claims to VERIFIED, issue a certificate, or authorize execution. Constraint PASS assertions at this phase are provisional and must not be treated as proofs.

**Phase 2 (trusted approval):** A separate Ed25519-authorized reviewer checks the selected strategy and claims against Git objects. `ApprovalExecution.execute` calls TrustedReviewIntegration to promote claims, validates the issuer HMAC certificate, consumes the review in the durable SQLite replay ledger, then invokes RuntimeController approval and EXECUTION gates. Invalid or absent review blocks execution. The original strict `engines.arde.evaluate` remains unchanged for callers requiring VERIFIED evidence before proposal.

Run `python -m unittest discover -s tests -p 'test_two_phase_e2e.py' -v`. The suite uses a real temporary SHA-256 Git repo and exercises SIA -> EVE -> ARDE provisional -> signed reviewer -> UTC EXECUTION, plus missing/forged review, wrong strategy, stale commit, hard constraint blocking, and replay.

Limitations: the reviewer key and issuer key are ephemeral test credentials, not production identity. ApprovalExecution still spans SQLite and UTC file updates without a shared atomic transaction; distributed transaction safety and crash recovery remain open. All `authorized=True` controller calls must be isolated behind the trusted service boundary, not exposed to untrusted engine callers.
