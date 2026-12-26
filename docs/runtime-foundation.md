# Runtime Controller + Contract Store v0.1

The UTC is stored as one JSON file per task. `ContractStore` uses an advisory `flock` lock and atomic `os.replace` to prevent lost updates on a single POSIX filesystem. Every update must match `lifecycle.revision` and increment it exactly once. No database, distributed locking or event-sourced durability is claimed.

`RuntimeController` validates the existing JSON Schema and semantic invariants. Engine proposals are strict envelopes with `task_id`, `base_revision`, `repository_commit`, `engine`, `changes`. DCI can only propose `context`, EVE only `evidence`, and ARDE only `decision` (without APPROVED status). SIA remains read-only and is not yet connected. Explicit controller approval and execution gates are separate methods; their `authorized=True` arguments are caller assertions, NOT authenticated identities. Do not expose these methods to untrusted callers without a real authorization adapter.

The state transition graph prevents skipping workflow stages. DCI cannot change repository revision silently; a future rebase operation must invalidate affected evidence and decisions. Verification and completion remain subject to the existing UTC validator. Controller does not execute user code or fetch GitHub sources.

Run from repository root: `python -m pip install -r requirements-validation.txt` and `python -m unittest discover -s tests -p 'test_runtime.py' -v`. CI's existing UTC workflow discovers all `test_*.py` tests.

Next: connect SIA as a read-only evidence candidate provider; add authenticated approval, rebase invalidation, provenance checks and full lifecycle integration tests before production use.
