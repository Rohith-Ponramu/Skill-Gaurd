# SkillGuard

**SkillGuard** is a local-first security verification and controlled installation CLI for AI-agent skills (starting with OpenAI Codex-compatible skills under `.agents/skills/` and `~/.agents/skills/`).

It combines deterministic source acquisition & quarantine, package inspection, real subprocess adapters for **NVIDIA SkillSpector** and **Cisco Skill Scanner**, a **Snyk-inspired risk taxonomy** (reference only—never transmits data to Snyk), dependency/OSV intelligence, use-case compatibility evaluation, privacy/data-egress controls, an independent **PASS / HOLD / BLOCK** policy engine, and hash-verified installation with rollback.

> **Security Rule**: Unknown is never PASS. The AI model is never the security authority. Untrusted skill scripts are never executed on the host.

## Architecture & Docs

- [Architecture Overview](docs/architecture/overview.md)
- [Data Flows & Trust Boundaries](docs/architecture/data-flows.md)
- [Threat Model](docs/threat-model/threat-model.md)
- [Upstream Scanner Research](docs/research/upstream-scanners.md)
- [Standards & APIs](docs/research/standards-and-apis.md)
- ADRs: [0001 Platform](docs/decisions/ADR-0001-platform-architecture.md) · [0002 Scanners](docs/decisions/ADR-0002-scanner-integration-strategy.md) · [0003 Policy](docs/decisions/ADR-0003-policy-engine-and-verdicts.md) · [0004 Privacy](docs/decisions/ADR-0004-privacy-and-egress-control.md)

## Installation

Requires **Python 3.11+** (Python 3.12/3.13 recommended for optional scanner wheels).

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

Optional upstream scanners (detected automatically via `skillguard doctor` / `skillguard engines`):

```powershell
# NVIDIA SkillSpector (Apache-2.0)
uv tool install --python 3.13 git+https://github.com/NVIDIA/skillspector.git

# Cisco AI Defense Skill Scanner (Apache-2.0)
pip install skill-scanner
```

## CLI Usage

```powershell
# Check installed runtimes and scanner engines
skillguard doctor
skillguard engines

# Scan a skill (never installs or executes scripts)
skillguard scan .\path\to\skill --use-case "frontend design" --agent codex

# Export machine-readable reports
skillguard scan .\path\to\skill --use-case "frontend design" --format json -o report.json
skillguard report <scan-id> --format sarif -o report.sarif

# Re-verify quarantine SHA-256 integrity
skillguard verify <scan-id>

# Install ONLY a PASS artifact with explicit confirmation
skillguard install <scan-id> --scope project --project-root .

# Roll back or uninstall
skillguard rollback <installation-id>
skillguard uninstall <installation-id>

# View history and privacy config
skillguard history
skillguard config
skillguard config --set-privacy LOCAL-ONLY
```

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | `PASS` |
| `1` | `HOLD` (incomplete, unverified, medium finding, conflict, compatibility gap) |
| `2` | `BLOCK` (confirmed malicious, critical/blocking high finding, integrity failure) |
| `3` | Operational error |

## Running Tests

```powershell
pytest
ruff check .
mypy skillguard
```

## Known Limitations

- `skillspector` and `skill-scanner` are optional external binaries; when absent, SkillGuard reports them as `UNAVAILABLE` and never fabricates results.
- `snyk-agent-scan` is used strictly as a risk-taxonomy research reference and is not executed locally.
- Isolated dynamic behavioral testing reports `NOT_PERFORMED` until a disposable container image with synthetic decoys is configured.
- Sigstore/SLSA cryptographic verification reports `UNAVAILABLE` if `cosign`/`gh` are not installed or no attestation bundle ships with the skill.
- No security tool provides 100% threat detection.

## License

MIT License — see [LICENSE](LICENSE). Upstream scanner references (NVIDIA SkillSpector, Cisco Skill Scanner, Snyk Agent Scan) are licensed under Apache-2.0 by their respective authors.
