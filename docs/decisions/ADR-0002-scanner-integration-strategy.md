# ADR-0002: Scanner Integration Strategy

- **Status**: Accepted
- **Date**: 2026-12-31

## Context

Upstream scanners have different dependency graphs (`yara-python` vs `yara-x`, `protobuf`, `magika`, LLM SDKs), Python version constraints (NVIDIA recommends 3.12/3.13; Cisco supports 3.10+), and privacy behaviors (Snyk sends metadata to a cloud service).

## Decision

1. **Subprocess Adapters, Not Hard Core Dependencies**: Integrate NVIDIA SkillSpector (`skillspector`) and Cisco Skill Scanner (`skill-scanner`) via isolated subprocess adapters (`skillguard/scanners/nvidia.py` and `skillguard/scanners/cisco.py`) using `shell=False`, explicit timeouts, minimal sanitized environments, and captured `stdout`/`stderr`.
   - Avoids dependency conflicts in SkillGuard's core runtime.
   - Avoids NVIDIA `--output` Windows path restrictions by capturing JSON from `stdout`.
   - Allows `skillguard doctor` and `skillguard engines` to detect and report exact installed versions and availability.
2. **No Silent Mocking**: If a scanner binary is not installed, returns non-zero without valid output, times out, or reports incomplete coverage, the adapter emits an explicit `UNAVAILABLE`, `FAILED`, or `INCOMPLETE` `EngineResult`—never a synthetic clean result.
3. **Snyk as Taxonomy Reference Only**: `snyk-agent-scan` is NOT executed automatically because it transmits metadata to a remote backend and may launch untrusted `stdio` MCP servers. Its threat categories are modeled locally in `skillguard/intelligence/snyk_taxonomy.py`.
4. **No Score Averaging**: Original scanner scores are preserved per finding and per engine result. Conflicting verdicts are surfaced explicitly to the policy engine.
5. **Cisco CEL Shadow Mode**: CEL decision outputs are captured as informational metadata; they cannot suppress confirmed findings from deterministic detectors.
