# JEIS Runtime End-to-End Validation v0.1

Run: `python -m unittest discover -s tests -p 'test_runtime_e2e.py' -v`.

The suite uses a temporary real SHA-256 Git repository, actual SIA/EVE/ARDE adapters, RuntimeController, UTC JSON schema and ContractStore. It tests pinned source reads, EVE literal evidence, ARDE fail-closed blocking without VERIFIED claims, tampering, stale SIA snapshots, wrong commit, contradictions, and stale optimistic concurrency. On rejected proposals, the UTC is compared before/after to verify no write.

**Trust boundary:** Literal `READY` is not semantic `VERIFIED`. No test-only promotion to VERIFIED, reviewer impersonation, approval or execution occurs. A trusted reviewer and valid certificate are required before approval; this suite does not claim to exercise that positive production path.

**Limitations:** Local filesystem locking is not a distributed transaction; GitHub Actions attestation, reviewer identity, key management, concurrent multi-process races, and full authenticated approval-to-execution remain outside this suite. These require separate integration tests with controlled signing keys and CI identities.
