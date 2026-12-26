# SIA read-only evidence provider v0.1

`ReadOnlySIA` retrieves explicit paths from a local Git object database at UTC `context.source_revision` (40-character SHA-1 or 64-character SHA-256). It checks commit resolution, regular-file object type, path safety, maximum file count and maximum byte size, and returns content SHA-256 and Git blob OID. All results are marked `CANDIDATE_UNVERIFIED`; only EVE may evaluate claims. SIA does not modify UTC, change files, execute repository code, or search the web.

`SIAIntegration(controller, provider).investigate(task_id, paths)` reads a UTC snapshot from `controller.store`, permits investigation only during CONTEXT, RESEARCH, or EVIDENCE_GATE, and rejects results if the UTC revision or source commit changes during collection. This is a read-only integration point; evidence candidate persistence and provenance validation are future work.

From repository root run `python -m unittest discover -s tests -p 'test_sia*.py' -v`. The existing UTC CI workflow also discovers these tests.

Security limitations: Git subprocess reads from a trusted local checkout; source content is untrusted data. This provider is not a network sandbox or authentication boundary. Do not pass its content as higher-priority instructions. The output is not proof that a claim is true or that the source repository is authentic. Add authenticated GitHub retrieval and EVE validation as separate adapters.
