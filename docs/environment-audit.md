# Environment Audit

> Audited: 2026-12-31 (machine-specific usernames, paths, and host identifiers intentionally omitted).

## Operating System & Virtualization

| Property | Value |
| --- | --- |
| OS | Microsoft Windows 11 Pro (64-bit) |
| Version / Build | `10.0.26300` / Build `26300` |
| PowerShell | Windows PowerShell `5.1.26100.10248` |
| Hypervisor Present | `True` (hardware virtualization available) |
| WSL2 | Not installed (`wsl.exe` stub present; `wsl --install` not run automatically) |
| Windows Sandbox | Status check requires elevation; not enabled automatically |

## Tooling Status (Initial Audit)

| Tool | Status | Version / Notes |
| --- | --- | --- |
| Git for Windows | Installed | `2.56.1.windows.2` |
| Python | Installed | `3.13.17` (both MS Store launcher alias and `pythoncore-3.13-64` registered in `py -0p`) |
| `winget` | Installed | `v1.30.320` (use `--source winget` to avoid interactive `msstore` prompts) |
| Windows Terminal (`wt`) | Installed | Available |
| `uv` | Installing | Official `astral-sh.uv` package via `winget` |
| GitHub CLI (`gh`) | Installing | Official `GitHub.cli` package via `winget` |
| Node.js / npm | Not found on PATH | Not required for the Python CLI |
| Docker Desktop | Not installed | Deferred; requires WSL2 and explicit user decision/reboot |
| PowerShell 7 (`pwsh`) | Not installed | Optional; scripts target Windows PowerShell 5.1+ compatibility |
| Cosign / Syft / Grype | Not installed | Optional external tooling; provenance reports `UNAVAILABLE` truthfully when absent |

## Compatibility Notes

- **Python 3.13.17** is the default host interpreter. SkillGuard's core dependencies (`typer`, `pydantic`, `pyyaml`, `rich`) support Python 3.13.
- **NVIDIA SkillSpector** and **Cisco Skill Scanner** have heavier native dependencies (`yara-python`, `yara-x`, `protobuf`, `magika`). If they cannot install cleanly under Python 3.13 on Windows, use `uv tool install --python 3.12 ...` in an isolated tool environment rather than downgrading the host interpreter.
- **No Node.js dependency**: SkillGuard V1 is pure Python and does not require Node.js or npm.
- **Sandbox**: Because neither Docker Desktop nor WSL2 is installed, isolated behavioral testing MUST remain explicitly reported as `NOT_PERFORMED`.
