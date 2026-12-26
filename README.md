# JEIS-CCA

**Julio Engineering Intelligence System - Cognitive Control Architecture**

JEIS-CCA is a universal, model-agnostic engineering-agent workflow for working across GitHub repositories, programming languages, frameworks, and application domains. It is not tied to any one client application or file format.

## Purpose

Reduce speculative code changes and repeated failed patches by requiring relevant context, version-compatible evidence, constrained decisions, and verifiable results.

## Core components

- **DCI**: context acquisition and repository understanding.
- **SIA**: targeted source selection and research.
- **EVE**: evidence provenance, compatibility, contradiction, and sufficiency checks.
- **ARDE**: causal reasoning, strategy comparison, and risk-aware decisions.
- **Execution & Verification**: reviewable changes, reproducible checks, and feedback from failures.

## Initial skill

`skills/jeis-engineer/SKILL.md` defines the first repository-engineering workflow. This is a specification baseline, not a claim of proven accuracy improvement.

## Scope separation

Domain-specific projects, including COL/DFF generation or scanning, belong in separate application repositories or optional domain-specific skills. Their requirements must not become global JEIS rules.

## Development

Use feature branches and pull requests. Do not merge without review. Add tests and evaluation fixtures before claiming reliability gains.
