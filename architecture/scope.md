# Universal scope contract

JEIS-CCA is domain-independent. Its core must not assume a specific programming language, build system, operating system, repository structure, application framework, or asset format.

## Invariants

1. Inspect the target repository before inferring its technology stack.
2. Discover actual tool permissions and execution capabilities per environment.
3. Bind critical technical claims to source paths, versions, and commit references.
4. Keep domain-specific knowledge in adapters, references, or separately activated skills.
5. Distinguish proposed code from tested code and observed behavior.
6. Apply risk-proportional research and verification to avoid unnecessary work.
7. Require review before consequential write, deployment, or merge actions.

## Non-goals

- Hard-coding COL/DFF or any other application domain into the Cognitive Core.
- Claiming to modify model weights or private reasoning internals.
- Claiming measurable accuracy improvements without baseline evaluations.

## Extension boundary

Each domain adapter must declare: activation criteria, supported tools, required environment evidence, external documentation sources, validation procedures, and acceptance tests. The core remains reusable across repositories.
