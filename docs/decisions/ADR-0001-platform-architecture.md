# ADR-0001: SkillGuard Platform Architecture

- **Status**: Accepted
- **Date**: 2026-12-31

## Context

Developers installing AI-agent skills (Codex, OpenCode, Claude Code, Cursor) face supply-chain threats, prompt injection, hidden Unicode instructions, credential harvesting, data exfiltration, malicious dependencies, and MCP tool poisoning. Running a single scanner or relying solely on an LLM judge is insufficient and violates defense-in-depth principles.

## Decision

Build SkillGuard as a modular, local-first Python CLI platform with strict separation between:
1. **Untrusted Acquisition & Quarantine**: Canonical source resolution, SSRF-safe downloads, safe archive extraction, SHA-256 content-addressed immutable snapshot storage.
2. **Deterministic Analysis & Intelligence**: Local package inspection engine, dependency manifest/lockfile parsing, OSV/Scorecard intelligence (respecting privacy mode), and real subprocess adapters for external scanners.
3. **Normalization & Preservation**: Common Pydantic schema preserving every scanner's original rule ID, severity, score, evidence, and execution status without averaging scores or erasing conflicts.
4. **Independent Policy Engine**: Deterministic rule-based enforcement returning `PASS`, `HOLD`, or `BLOCK`. Unknown or incomplete coverage never maps to `PASS`. The AI model is never the security authority.
5. **Controlled Installation Manager**: Explicit user authorization required; only `PASS` artifacts are eligible; post-install SHA-256 verification; atomic copy without script execution; rollback and uninstall tracking in SQLite.

## Consequences

- Clean, testable interfaces allow independent evolution of scanners, agent adapters, and policy profiles.
- Windows is treated as a first-class target (path normalization, reserved filenames, safe subprocess execution without shell interpolation).
- If an external scanner or sandbox backend is absent on the host, SkillGuard reports that capability as `UNAVAILABLE` / `NOT_PERFORMED` rather than faking results.
