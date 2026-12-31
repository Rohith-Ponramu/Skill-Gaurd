# ADR-0003: Policy Engine and Verdicts

- **Status**: Accepted
- **Date**: 2026-12-31

## Context

Security gates fail when they silently turn uncertainty, missing tools, or scanner disagreements into passing verdicts, or when configuration overrides allow confirmed malware through.

## Decision

The independent policy engine (`skillguard/policy/engine.py`) emits one of three deterministic verdicts:
- **BLOCK** (exit code `2`): Any confirmed malware, unauthorized data exfiltration, credential theft, destructive behavior, compromised/tampered artifact, or unresolved `CRITICAL` / blocking `HIGH` finding. Non-overridable by standard configuration.
- **HOLD** (exit code `1`): Incomplete analysis, coverage gaps, scanner failure or unavailability (when required by policy), unverified provenance (when required), `OVERPRIVILEGED` / `MISMATCH` / `UNKNOWN` use-case compatibility, unresolved `MEDIUM` findings, conflicting scanner results, or missing required behavioral testing.
- **PASS** (exit code `0`): All mandatory checks completed with sufficient coverage, compatible intended use, acceptable provenance, and zero unresolved blocking, high, or medium findings (under default policy).

Operational errors use exit code `3`.

Manual review records may annotate or resolve *uncertain* findings (e.g., false positives flagged for review) in an append-only audit trail, but must never delete or erase original evidence.
