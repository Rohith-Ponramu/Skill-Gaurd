# SkillGuard Data Flows & Trust Boundaries

## Trust Boundaries

1. **TB1 — Untrusted External Input -> Quarantine**: Remote Git repositories, HTTPS archives (ZIP/TAR.GZ), local directories, and standalone `SKILL.md` files cross into the immutable quarantine directory. Controls: SSRF blocking, redirect validation, archive bomb limits, path traversal & symlink blocking, SHA-256 manifest.
2. **TB2 — Quarantine -> Static & External Scanners**: Read-only access to quarantined files. Controls: no shell interpolation (`shell=False`), sanitized environment variables, timeouts, stdout capture, no automatic execution of skill scripts or MCP servers.
3. **TB3 — Local Host -> External Network**: Controlled exclusively by `PrivacyController`. `LOCAL-ONLY` blocks all outbound traffic. `STANDARD` logs every metadata request to `egress_events` and requires explicit consent before transmitting any skill contents.
4. **TB4 — Quarantine -> Agent Installation Target**: Controlled by `InstallationManager`. Only `PASS` scans with explicit user confirmation and matching SHA-256 digests are copied. Rollback snapshots are preserved before overwriting an existing installation.
