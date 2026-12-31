# SkillGuard Continuity & Handoff

## 1. What SkillGuard Is

SkillGuard is a local-first security verification and controlled installation CLI for AI-agent skills (Codex `.agents/skills/` and `~/.agents/skills/` first). It enforces deterministic `PASS` / `HOLD` / `BLOCK` policy verdicts independent of AI models.

## 2. Current State

- **Branch**: `feature/skillguard-v1` (branched cleanly from `origin/main` commit `a27dd9b`)
- **Repository**: `https://github.com/Rohith-Ponramu/Skill-Gaurd`
- **Python Environment**: Python `3.13.17` managed with `uv 0.14.0` (`.venv/` + `uv.lock`)
- **License**: MIT (matching `origin/main`)

## 3. Completed & Working

- Core Pydantic v2 schemas, config, SHA-256 bundle hashing, Windows-safe path validation, safe subprocess runner (`shell=False`, sanitized env)
- Source acquisition engine with immutable quarantine, SSRF & redirect protection, ZIP/TAR symlink/traversal/bomb guards
- Full package inspection engine (prompt injection, hidden Unicode, credentials/secrets, exfil, fetch-and-pipe, reverse shell, destructive cmds, obfuscation, persistence, privesc, MCP configs, Python AST, npm lifecycle hooks)
- Snyk-inspired risk taxonomy (reference only; zero network calls to Snyk)
- Dependency manifest parsing, pinning checks, OSV.dev `querybatch` (`STANDARD`) + offline JSON snapshot support (`LOCAL-ONLY`)
- OpenSSF Scorecard lookup (metadata-only, gated by privacy controller)
- NVIDIA SkillSpector & Cisco Skill Scanner subprocess adapters (honest `UNAVAILABLE` when binaries are absent)
- Use-case compatibility evaluator (`MATCH` / `OVERPRIVILEGED` / `MISMATCH` / `UNKNOWN`)
- Independent deterministic policy engine (`PASS`=0, `HOLD`=1, `BLOCK`=2)
- Controlled Codex installation manager with pre/post SHA-256 verification, uninstall, and rollback
- SQLite history + egress audit log, JSON / Markdown / SARIF 2.1.0 reporting
- Typer CLI: `scan`, `inspect`, `verify`, `report`, `install`, `uninstall`, `rollback`, `history`, `config`, `engines`, `doctor`
- Windows setup scripts (`scripts/setup-windows.ps1`, `scripts/doctor.ps1`) and GitHub Actions CI (`.github/workflows/ci.yml`)

## 4. Not Installed / Explicitly Deferred

- `skillspector` (NVIDIA) and `skill-scanner` (Cisco) are **not installed** in the host environment; adapters report `UNAVAILABLE`.
- Docker Desktop / WSL2 is **not installed**; isolated behavioral sandbox reports `NOT_PERFORMED`.
- `cosign` is **not installed**; cryptographic build provenance reports `UNAVAILABLE` when absent.
- `gh` (`2.108.0`) is installed but **not authenticated** (`gh auth login` required to push if Git credential manager does not prompt).

## 5. Exact Setup on Another Windows 11 Machine

```powershell
git clone https://github.com/Rohith-Ponramu/Skill-Gaurd.git
cd Skill-Gaurd
git checkout feature/skillguard-v1
powershell -ExecutionPolicy Bypass -File .\scripts\setup-windows.ps1
```

## 6. Exact Test Commands

```powershell
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy skillguard
uv run skillguard doctor
uv run skillguard engines
```

## 7. Next Three Highest-Priority Tasks

1. Authenticate `gh` / Git and verify GitHub Actions CI passes on `windows-latest` and `ubuntu-latest` for Python 3.11–3.13.
2. Install NVIDIA SkillSpector and Cisco Skill Scanner in isolated `uv tool --python 3.12` environments and run live integration fixtures against both adapters (updating JSON parsers if any upstream field names differ).
3. Design and validate a disposable, network-disabled container sandbox image with synthetic decoy credentials for behavioral testing (otherwise keep `NOT_PERFORMED`).

## 8. Key Files

- `skillguard/cli.py` — CLI entrypoints
- `skillguard/pipeline.py` — end-to-end scan orchestration
- `skillguard/policy/engine.py` — deterministic `PASS`/`HOLD`/`BLOCK` authority
- `skillguard/acquisition/{engine,archive,ssrf}.py` — safe acquisition & quarantine
- `skillguard/scanners/{nvidia,cisco}.py` — external scanner adapters
- `skillguard/installation/{codex,manager}.py` — hash-bound install/rollback/uninstall
- `docs/implementation-status.md` — component status matrix
- `docs/decisions/ADR-*.md` — architecture decisions
