# ARDE Runtime v0.1

ARDE evaluates explicit strategy candidates and submits **PENDING** (or **BLOCKED**) decisions to UTC through `RuntimeController.apply`. It cannot grant `APPROVED`, mutate evidence, or authorize execution.

Candidate fields: `id` (unique), `required_claims` (VERIFIED claim IDs), `checks` (`rule`, `claim_id`, `result`: PASS/FAIL), `risks` (`description`, `severity`: LOW/MEDIUM/HIGH/CRITICAL), `verification_plan` (nonempty string list), `complexity` (integer 1..5).

For each UTC HARD constraint, a candidate must supply a PASS check referencing a VERIFIED required claim. Missing/failed checks block that candidate. SOFT failures are ranked before worst risk, total risk, complexity and stable ID. If none feasible, decision is BLOCKED. This is a deterministic constraint filter, **not** a semantic theorem prover: reviewer-supplied PASS assertions must be independently checked. The UTC `decision` schema stores only strategy ID, rationale and risks; detailed evaluation/audit records are not persisted in v0.1.

Call `propose_arde(controller, task_id, candidates, expected_revision=..., expected_commit=...)` only after EVE READY, trusted semantic review, and lifecycle DECISION. Controller enforces commit binding, optimistic concurrency and field ownership. Reviewer authorization and semantic certificate are still mandatory for later approval/execution.

Run: `python -m unittest -v tests.test_arde` (or `python -m unittest discover -s tests -p 'test_arde.py'`).
