# Evidence Provenance Validator v0.1

Offline verification against a **trusted local checkout**. Invoke `python scripts/evidence_provenance.py manifest.json --workspace .`.

Manifest format: `{"version":1,"records":[{"type":"git_blob","commit":"<full-commit-sha>","path":"README.md","sha256":"<sha256-of-file-at-commit>"}]}`. Other record types:
- `dependency`: `lockfile`, `sha256` (of lockfile bytes), `name`, `version`. Only the explicit JSON snapshot format `{"dependencies":{"name":"exact-version"}}` is supported; native npm/Gradle/Python lockfile parsers are not implemented.
- `test_report`: `report` (JUnit XML), `sha256` (report bytes). Rejects empty, failed, errored and skipped reports.

The validator checks that Git resolves the commit and that the specified blob bytes match the digest. It does **not** authenticate the remote GitHub identity, verify commit signatures, prove a dependency was installed, or prove a JUnit report came from a trusted CI run. Hashes protect integrity only if the expected hash comes from a separately trusted source. CI tests cover positive and negative fixtures; connecting results to UTC `evidence_ref`, signed CI attestations, native lockfiles and remote GitHub provenance requires further integration.
