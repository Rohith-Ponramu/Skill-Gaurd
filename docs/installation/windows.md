# Windows 11 Installation & Setup

## Prerequisites

- **Windows 11** (64-bit)
- **Git for Windows** (`winget install --id Git.Git --source winget`)
- **Python 3.11–3.13** (`winget install --id Python.Python.3.13 --source winget`)
- **uv** (installed automatically by `scripts\setup-windows.ps1` via `astral-sh.uv`)

> Node.js is **not** required for SkillGuard V1.

## Quick Setup (Recommended)

```powershell
git clone https://github.com/Rohith-Ponramu/Skill-Gaurd.git
cd Skill-Gaurd
git checkout feature/skillguard-v1
powershell -ExecutionPolicy Bypass -File .\scripts\setup-windows.ps1
```

This script is safe to rerun. It:
1. Checks Git and Python.
2. Installs `uv` if missing (`--source winget`).
3. Runs `uv sync --all-extras` to create `.venv` with pinned/locked dependencies.
4. Verifies `uv run skillguard doctor`.
5. Runs `uv run pytest`.

## Check Environment

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\doctor.ps1
uv run skillguard doctor
uv run skillguard engines
```

## Optional External Scanners (Isolated Environments)

Do **not** downgrade your host Python. Install heavy scanners into isolated `uv` tool environments:

```powershell
# NVIDIA SkillSpector (Apache-2.0)
uv tool install --python 3.12 git+https://github.com/NVIDIA/skillspector.git

# Cisco AI Defense Skill Scanner (Apache-2.0)
uv tool install --python 3.12 skill-scanner
```

If either tool is not installed, `skillguard` explicitly reports it as `UNAVAILABLE` and never fabricates results.

## Uninstall

```powershell
Remove-Item -Recurse -Force .venv
# Optionally remove local scan history and quarantine snapshots:
Remove-Item -Recurse -Force "$env:USERPROFILE\.skillguard"
```

## Troubleshooting

- **Newly installed tools not found**: Restart your terminal or refresh `PATH` via `scripts\doctor.ps1`.
- **`winget` hangs on `msstore` prompt**: Always pass `--source winget`.
- **Behavioral sandbox**: Requires a verified disposable container backend. When absent, SkillGuard reports `NOT_PERFORMED` rather than executing untrusted code on Windows.
