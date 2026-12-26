# UTC Contract Validation Engine

Run `python -m pip install -r requirements-validation.txt`, then `python -m unittest discover -s tests -p 'test_*.py' -v` and `python scripts/contract_validator.py tests/fixtures/task-contract.example.json` from repository root.

Exit codes: 0 valid, 1 invalid contract, 2 loading or schema error. Output is JSON containing `valid` and `errors`.

The validator checks Draft 2020-12 JSON Schema first, then cross-field invariants: unique criterion/claim IDs, valid references, PASS evidence references, VERIFIED claim provenance presence, execution authorization gates, COMPLETE conditions and contiguous lifecycle event chains.

Limitations: source URLs and test evidence references are checked for presence, not fetched or independently authenticated. It cannot prove a real test ran, user approval exists, or a claim is true. Lifecycle chain continuity is checked, but a full permitted-transition graph and cross-revision audit are future work. CI runs tests and validates the example fixture; real task contracts should be validated separately when generated.
