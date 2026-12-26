# JEIS-CCA v0.1 architecture

JEIS is a model-agnostic, evidence-driven software engineering workflow. It does not alter model weights or private reasoning internals.

- **DCI:** acquire relevant repository context and identify knowledge gaps.
- **SIA:** select version-compatible sources based on evidence needs.
- **EVE:** validate claims, provenance, contradictions and sufficiency.
- **ARDE:** evaluate causes, constraints, alternatives and risks.
- **Execution/Verification:** implement reviewable changes and check actual outcomes.

Flow: Intake -> Context -> Research -> Evidence gate -> Decision -> Execute -> Verify -> Report. Failed verification produces new evidence and may return to context gathering.

This is an initial specification, not a proven performance improvement.
