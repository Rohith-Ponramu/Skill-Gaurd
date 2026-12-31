# ADR-0004: Privacy and Data-Egress Control

- **Status**: Accepted
- **Date**: 2026-12-31

## Context

Developers evaluating proprietary or sensitive skills must ensure skill contents and local secrets are never leaked to third-party services, logs, or reports.

## Decision

1. **Two Explicit Privacy Modes**:
   - `LOCAL-ONLY` (default): Zero external LLM calls, zero skill-content uploads, zero remote binary uploads, zero telemetry, zero remote vulnerability/metadata lookups. Uses only offline vulnerability snapshots if supplied.
   - `STANDARD`: Permits disclosed metadata-only lookups (OSV package/version queries, OpenSSF Scorecard repo path queries, public GitHub/GitLab metadata). Any external skill-content analysis requires an explicit consent prompt displaying destination, data transmitted, purpose, and privacy implications.
2. **Data-Egress Audit Log**: Every attempted or blocked outbound request is recorded in SQLite (`egress_events`) with timestamp, mode, destination, data class, allowed/blocked status, and reason.
3. **Secret Redaction**: All log messages, evidence snippets, and reports pass through `skillguard/privacy/redactor.py` to mask API keys, bearer tokens, AWS keys, private keys, GitHub tokens, and similar credentials.
