# EVE Runtime v0.1

`EvidenceValidator` re-reads SIA candidates from the pinned local Git commit, checks SHA-256 content digest, byte count, text content, and Git blob OID when provided. It evaluates explicit literal-presence requirements, returning `SUPPORTED` or `UNVERIFIED` claims and `READY` or `INVESTIGATE` evidence sufficiency. It flags conflicting *declared polarities* for the same proposition and scope as `CONTRADICTED`. This is not semantic or causal contradiction detection.

`EVEIntegration` requires UTC `EVIDENCE_GATE`, matching task/revision/commit, and submits only the `evidence` section through `RuntimeController.apply`; concurrency and schema validation remain controller responsibilities.

**Trust boundary:** `READY` here means all requested literal-presence checks passed, not that arbitrary technical claims are true or a code change is safe. The generated claim statement is limited to literal presence to avoid promoting unsupported semantics. Repository content remains untrusted. A future EVE must validate API compatibility, independent provenance, causal claims, and action-specific evidence requirements before allowing ARDE decisions. The current controller's READY gate should not be treated as production authorization.

Run `python -m unittest discover -s tests -p 'test_eve.py' -v` from repository root. Existing CI discovers `test_*.py`.
