# Security Policy

## Reporting a Vulnerability

Do not open public issues for security vulnerabilities in SkillGuard itself. Please report them privately to the repository maintainers with reproduction steps, affected version, and impact assessment.

## Design Guarantees

- SkillGuard never executes untrusted skill scripts, Git hooks, package install scripts, or MCP servers on the host.
- `LOCAL-ONLY` privacy mode blocks all outbound network requests.
- Confirmed `BLOCK` findings cannot be bypassed by ordinary configuration overrides.
- Unknown or incomplete scan coverage never produces a `PASS` verdict.
