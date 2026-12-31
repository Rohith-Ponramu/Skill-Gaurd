"""Isolated behavioral testing runner.

CRITICAL SAFETY RULES:
- Never execute untrusted skill scripts on the host machine.
- Never automatically start untrusted MCP servers.
- Network access is disabled by default.
- If no safe container/sandbox backend is available, explicitly report
  ``status = NOT_PERFORMED``. Never fake a passing dynamic test.
"""

from __future__ import annotations

from pathlib import Path

from skillguard.models import BehavioralReport, EngineStatus
from skillguard.utils.subprocess_safe import resolve_executable


def detect_sandbox_backend() -> str | None:
    """Detect an available container isolation backend (docker/podman)."""
    for candidate in ("docker", "podman"):
        if resolve_executable(candidate):
            return candidate
    return None


def run_behavioral_analysis(
    artifact_path: Path,
    *,
    allow_network: bool = False,
) -> BehavioralReport:
    """Attempt safe isolated behavioral analysis or report NOT_PERFORMED."""
    if allow_network:
        raise ValueError(
            "Network access in behavioral testing is disabled by default and requires a dedicated simulated sink."
        )

    backend = detect_sandbox_backend()
    if backend is None:
        return BehavioralReport(
            status=EngineStatus.NOT_PERFORMED,
            isolation_backend="none",
            network_enabled=False,
            non_root=False,
            read_only_artifact=True,
            reason=(
                "Safe isolation unavailable (neither Docker nor Podman is installed). "
                "Untrusted scripts are NEVER executed on the host machine."
            ),
        )

    # Even when Docker/Podman binaries exist on PATH, we do not auto-execute
    # untrusted skill entrypoints without a verified disposable sandbox image.
    return BehavioralReport(
        status=EngineStatus.NOT_PERFORMED,
        isolation_backend=backend,
        network_enabled=False,
        non_root=True,
        read_only_artifact=True,
        reason=(
            f"Backend '{backend}' detected, but no pre-built disposable SkillGuard "
            "sandbox image with synthetic decoys is configured. Static checks remain active."
        ),
    )
