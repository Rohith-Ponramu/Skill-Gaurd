"""Integration tests covering full scan pipeline, installation, hash verification, and rollback."""

from __future__ import annotations

from pathlib import Path

import pytest

from skillguard.config import SkillGuardConfig
from skillguard.installation.manager import (
    InstallationError,
    install_verified_artifact,
    rollback_artifact,
)
from skillguard.models import PrivacyMode, Verdict
from skillguard.pipeline import execute_scan
from skillguard.sandbox.runner import run_behavioral_analysis
from skillguard.utils.hashing import sha256_directory

FIXTURES = Path(__file__).parent.parent / "fixtures"


def _make_config(tmp_path: Path) -> SkillGuardConfig:
    return SkillGuardConfig(
        state_dir=str(tmp_path / "state"),
        privacy_mode=PrivacyMode.LOCAL_ONLY,
    )


def test_malicious_skill_is_blocked(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    scan = execute_scan(
        str(FIXTURES / "malicious_skill"),
        cfg,
        use_case="formatting utility",
        agent="codex",
        scope="project",
    )
    assert scan.policy.verdict == Verdict.BLOCK
    assert scan.policy.exit_code == 2
    assert any(f.is_blocking for f in scan.findings)
    # Secrets must be redacted in evidence
    for f in scan.findings:
        assert "ghp_1234567890" not in f.evidence


def test_benign_skill_passes_and_installs_exact_content(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    scan = execute_scan(
        str(FIXTURES / "benign_skill"),
        cfg,
        use_case="frontend design guidelines",
        agent="codex",
        scope="project",
    )
    assert scan.policy.verdict == Verdict.PASS

    project_root = tmp_path / "project"
    project_root.mkdir()

    # Unauthorized install rejected
    with pytest.raises(InstallationError, match="authorization"):
        install_verified_artifact(scan, cfg, authorized=False, project_root=project_root)

    # Authorized install succeeds and matches exact SHA-256
    inst = install_verified_artifact(scan, cfg, authorized=True, project_root=project_root)
    assert Path(inst.destination_path).exists()
    assert sha256_directory(Path(inst.destination_path)) == scan.artifact.bundle_sha256


def test_hash_mismatch_prevents_install(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    scan = execute_scan(
        str(FIXTURES / "benign_skill"),
        cfg,
        use_case="frontend design guidelines",
        agent="codex",
        scope="project",
    )
    assert scan.policy.verdict == Verdict.PASS

    # Tamper with quarantined file after scan
    skill_md = Path(scan.artifact.quarantine_path) / "SKILL.md"
    skill_md.write_text(skill_md.read_text(encoding="utf-8") + "\n# tampered", encoding="utf-8")

    with pytest.raises(InstallationError, match="hash mismatch"):
        install_verified_artifact(scan, cfg, authorized=True, project_root=tmp_path / "proj")


def test_rollback_restores_prior_installation(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    project_root = tmp_path / "proj"
    prior_dir = project_root / ".agents" / "skills" / "frontend-design-helper"
    prior_dir.mkdir(parents=True)
    (prior_dir / "SKILL.md").write_text("OLD_VERSION_CONTENT", encoding="utf-8")

    scan = execute_scan(
        str(FIXTURES / "benign_skill"),
        cfg,
        use_case="frontend design guidelines",
        agent="codex",
        scope="project",
    )
    inst = install_verified_artifact(scan, cfg, authorized=True, project_root=project_root)
    assert "OLD_VERSION_CONTENT" not in (prior_dir / "SKILL.md").read_text(encoding="utf-8")

    rolled = rollback_artifact(inst)
    assert rolled.status == "ROLLED_BACK"
    assert (prior_dir / "SKILL.md").read_text(encoding="utf-8") == "OLD_VERSION_CONTENT"


def test_behavioral_network_disabled_by_default(tmp_path: Path) -> None:
    report = run_behavioral_analysis(tmp_path, allow_network=False)
    assert report.network_enabled is False
    with pytest.raises(ValueError, match="disabled by default"):
        run_behavioral_analysis(tmp_path, allow_network=True)
