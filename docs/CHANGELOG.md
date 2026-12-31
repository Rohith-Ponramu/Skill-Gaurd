# Changelog

## 0.1.0 (2026-12-31) — Initial SkillGuard V1 on `feature/skillguard-v1`

- Reconciled local workspace with `https://github.com/Rohith-Ponramu/Skill-Gaurd` (`origin/main` at `a27dd9b`), preserving remote MIT `LICENSE`.
- Added environment audit, Windows setup script (`scripts/setup-windows.ps1`), doctor script (`scripts/doctor.ps1`), and Windows install guide.
- Added GitHub Actions CI (`.github/workflows/ci.yml`), Dependabot config, `HANDOFF.md`, `PROJECT_STATE.md`, `AGENTS.md`, `docs/ROADMAP.md`, and `docs/implementation-status.md`.
- Implemented core CLI, acquisition/SSRF/archive guards, package inspection, NVIDIA & Cisco subprocess adapters, Snyk taxonomy reference, OSV/Scorecard intelligence, policy engine, Codex install manager with rollback/uninstall, SQLite storage, and JSON/Markdown/SARIF reporting.
- Expanded acceptance tests covering CLI exit codes, JSON/SARIF validity, uninstall, malformed manifests, and offline OSV vulnerability detection.
- Fixed ruff lint/formatting items and verified `mypy` (0 errors) and `pytest`.
