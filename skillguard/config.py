"""Configuration management for SkillGuard."""

from __future__ import annotations

import json
import os
from pathlib import Path

from pydantic import BaseModel, Field

from skillguard.models import PrivacyMode


def default_state_dir() -> Path:
    """Return the default SkillGuard state directory (cross-platform)."""
    env_home = os.environ.get("SKILLGUARD_HOME")
    if env_home:
        return Path(env_home).expanduser().resolve()
    return (Path.home() / ".skillguard").resolve()


class AcquisitionLimits(BaseModel):
    """Safety limits applied during source acquisition and archive extraction."""

    max_download_bytes: int = 50 * 1024 * 1024  # 50 MiB
    max_extracted_bytes: int = 100 * 1024 * 1024  # 100 MiB
    max_file_count: int = 2000
    max_single_file_bytes: int = 10 * 1024 * 1024  # 10 MiB
    max_compression_ratio: float = 100.0
    max_archive_depth: int = 2
    max_redirects: int = 5
    request_timeout_seconds: int = 30
    allow_http_for_tests: bool = False


class PolicyConfig(BaseModel):
    """Configurable policy settings (cannot bypass confirmed malicious BLOCK rules)."""

    require_nvidia_scanner: bool = False
    require_cisco_scanner: bool = False
    require_verified_provenance: bool = False
    require_behavioral_testing: bool = False
    hold_on_medium_findings: bool = True
    hold_on_unknown_compatibility: bool = True
    hold_on_overprivileged: bool = True
    hold_on_coverage_gaps: bool = True
    hold_on_limited_coverage: bool = True
    min_coverage_ratio: float = 0.8


class SkillGuardConfig(BaseModel):
    """Top-level SkillGuard configuration."""

    state_dir: str = Field(default_factory=lambda: str(default_state_dir()))
    privacy_mode: PrivacyMode = PrivacyMode.LOCAL_ONLY
    limits: AcquisitionLimits = Field(default_factory=AcquisitionLimits)
    policy: PolicyConfig = Field(default_factory=PolicyConfig)
    offline_osv_db_path: str | None = None
    nvidia_scanner_bin: str = "skillspector"
    cisco_scanner_bin: str = "skill-scanner"
    enable_cisco_cel_shadow: bool = True

    @property
    def state_path(self) -> Path:
        return Path(self.state_dir)

    @property
    def quarantine_dir(self) -> Path:
        return self.state_path / "quarantine"

    @property
    def db_path(self) -> Path:
        return self.state_path / "skillguard.sqlite3"

    @property
    def backups_dir(self) -> Path:
        return self.state_path / "backups"

    @property
    def config_path(self) -> Path:
        return self.state_path / "config.json"


def load_config(config_file: Path | None = None) -> SkillGuardConfig:
    """Load configuration from disk or return hardened defaults."""
    target = config_file or (default_state_dir() / "config.json")
    if target.exists():
        data = json.loads(target.read_text(encoding="utf-8"))
        return SkillGuardConfig.model_validate(data)
    return SkillGuardConfig()


def save_config(cfg: SkillGuardConfig, config_file: Path | None = None) -> Path:
    """Persist configuration to disk."""
    target = config_file or cfg.config_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(cfg.model_dump_json(indent=2), encoding="utf-8")
    return target
