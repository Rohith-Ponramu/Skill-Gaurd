"""Abstract base interface for SkillGuard scanner adapters."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from skillguard.models import EngineResult, Severity
from skillguard.privacy.controller import PrivacyController


def map_severity(raw: str | None) -> Severity:
    """Normalize upstream severity strings to SkillGuard Severity."""
    val = (raw or "").strip().upper()
    if val in ("CRITICAL", "CRIT", "SEVERE"):
        return Severity.CRITICAL
    if val in ("HIGH", "ERROR"):
        return Severity.HIGH
    if val in ("MEDIUM", "MED", "MODERATE", "WARNING", "WARN"):
        return Severity.MEDIUM
    if val in ("LOW", "MINOR"):
        return Severity.LOW
    return Severity.INFO


class ScannerAdapter(ABC):
    """Contract implemented by external security scanner adapters."""

    name: str

    @abstractmethod
    def detect(self) -> tuple[bool, str]:
        """Return ``(available, version_or_reason)`` for the scanner binary."""

    @abstractmethod
    def scan(
        self,
        artifact_path: Path,
        privacy: PrivacyController,
        *,
        timeout: int = 180,
    ) -> EngineResult:
        """Run the scanner against a read-only quarantined artifact directory."""
