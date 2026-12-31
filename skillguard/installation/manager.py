"""Controlled installation manager enforcing PASS, consent, hash binding, and rollback."""

from __future__ import annotations

import shutil
import uuid
from pathlib import Path

from skillguard.config import SkillGuardConfig
from skillguard.installation.base import AgentInstallAdapter
from skillguard.installation.codex import CodexInstallAdapter
from skillguard.models import InstallationRecord, ScanRecord, Verdict
from skillguard.utils.hashing import sha256_directory
from skillguard.utils.paths import resolve_within_root


class InstallationError(RuntimeError):
    """Raised when a controlled installation, uninstall, or rollback fails safety checks."""


_ADAPTERS: dict[str, AgentInstallAdapter] = {
    "codex": CodexInstallAdapter(),
}


def get_adapter(agent_name: str) -> AgentInstallAdapter:
    adapter = _ADAPTERS.get(agent_name.strip().lower())
    if adapter is None:
        raise InstallationError(
            f"No installation adapter registered for agent {agent_name!r}. "
            f"Available: {', '.join(sorted(_ADAPTERS))}"
        )
    return adapter


def install_verified_artifact(
    scan: ScanRecord,
    config: SkillGuardConfig,
    *,
    authorized: bool,
    project_root: Path | None = None,
    scope_override: str | None = None,
) -> InstallationRecord:
    """Install the exact scanned artifact only if PASS, authorized, and hash-verified."""
    if scan.policy.verdict != Verdict.PASS:
        raise InstallationError(
            f"Refusing to install scan {scan.scan_id}: verdict is {scan.policy.verdict.value} (only PASS allowed)."
        )
    if not authorized:
        raise InstallationError(
            "Explicit user authorization is required before installing any skill."
        )

    quarantine_path = Path(scan.artifact.quarantine_path)
    if not quarantine_path.exists():
        raise InstallationError(f"Quarantine snapshot missing: {quarantine_path}")

    pre_hash = sha256_directory(quarantine_path)
    if pre_hash != scan.artifact.bundle_sha256:
        raise InstallationError(
            f"Pre-install hash mismatch for {scan.scan_id}: expected {scan.artifact.bundle_sha256}, got {pre_hash}."
        )

    adapter = get_adapter(scan.compatibility.target_agent)
    scope = scope_override or scan.compatibility.installation_scope
    dest = adapter.target_dir(scan.artifact.skill_name, scope=scope, project_root=project_root)

    installation_id = f"inst-{uuid.uuid4().hex[:12]}"
    rollback_path: Path | None = None

    # Preserve existing destination for rollback
    if dest.exists():
        rollback_path = config.backups_dir / installation_id
        rollback_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(dest, rollback_path, symlinks=False)
        shutil.rmtree(dest)

    dest.mkdir(parents=True, exist_ok=True)

    # Copy exact verified files without executing anything
    for entry in scan.artifact.files:
        src_file = quarantine_path / Path(*entry.relative_path.split("/"))
        dst_file = resolve_within_root(dest, entry.relative_path)
        dst_file.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_file, dst_file)

    post_hash = sha256_directory(dest)
    if post_hash != scan.artifact.bundle_sha256:
        # Roll back immediately on verification failure
        shutil.rmtree(dest, ignore_errors=True)
        if rollback_path and rollback_path.exists():
            shutil.copytree(rollback_path, dest, symlinks=False)
        raise InstallationError(
            f"Post-install hash mismatch: expected {scan.artifact.bundle_sha256}, got {post_hash}. Rolled back."
        )

    return InstallationRecord(
        installation_id=installation_id,
        scan_id=scan.scan_id,
        skill_name=scan.artifact.skill_name,
        target_agent=adapter.agent_name,
        scope=scope,
        destination_path=str(dest),
        bundle_sha256=post_hash,
        version=scan.artifact.version,
        source_url=scan.artifact.source_url,
        rollback_path=str(rollback_path) if rollback_path else None,
        status="INSTALLED",
    )


def uninstall_artifact(record: InstallationRecord) -> InstallationRecord:
    """Remove an installed skill directory."""
    dest = Path(record.destination_path)
    if dest.exists():
        shutil.rmtree(dest)
    record.status = "UNINSTALLED"
    return record


def rollback_artifact(record: InstallationRecord) -> InstallationRecord:
    """Restore the prior state backed up before installation."""
    dest = Path(record.destination_path)
    if dest.exists():
        shutil.rmtree(dest)
    if record.rollback_path:
        backup = Path(record.rollback_path)
        if backup.exists():
            shutil.copytree(backup, dest, symlinks=False)
            record.status = "ROLLED_BACK"
            return record
        raise InstallationError(f"Rollback backup missing: {backup}")
    record.status = "ROLLED_BACK_CLEAN"
    return record
