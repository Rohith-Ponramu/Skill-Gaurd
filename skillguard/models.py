"""Core Pydantic v2 schemas for SkillGuard."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(UTC)


class PrivacyMode(StrEnum):
    LOCAL_ONLY = "LOCAL-ONLY"
    STANDARD = "STANDARD"


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Confidence(StrEnum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class FindingStatus(StrEnum):
    OPEN = "OPEN"
    REVIEWED_ACCEPTED = "REVIEWED_ACCEPTED"
    FALSE_POSITIVE_ANNOTATED = "FALSE_POSITIVE_ANNOTATED"
    CONFIRMED = "CONFIRMED"


class EngineStatus(StrEnum):
    COMPLETED = "COMPLETED"
    INCOMPLETE = "INCOMPLETE"
    FAILED = "FAILED"
    UNAVAILABLE = "UNAVAILABLE"
    SKIPPED = "SKIPPED"
    NOT_PERFORMED = "NOT_PERFORMED"


class Verdict(StrEnum):
    PASS = "PASS"  # noqa: S105
    HOLD = "HOLD"
    BLOCK = "BLOCK"


class CompatibilityStatus(StrEnum):
    MATCH = "MATCH"
    OVERPRIVILEGED = "OVERPRIVILEGED"
    MISMATCH = "MISMATCH"
    UNKNOWN = "UNKNOWN"


class SourceType(StrEnum):
    LOCAL_DIR = "LOCAL_DIR"
    LOCAL_SKILL_MD = "LOCAL_SKILL_MD"
    LOCAL_ARCHIVE = "LOCAL_ARCHIVE"
    GIT_REPO = "GIT_REPO"
    HTTPS_ARCHIVE = "HTTPS_ARCHIVE"
    REGISTRY = "REGISTRY"


class VerificationStatus(StrEnum):
    VERIFIED = "VERIFIED"
    UNVERIFIED = "UNVERIFIED"
    FAILED = "FAILED"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    UNAVAILABLE = "UNAVAILABLE"


class FileEntry(BaseModel):
    """Inventory record for a single file inside a quarantined skill snapshot."""

    relative_path: str
    size_bytes: int
    sha256: str
    file_type: str
    is_hidden: bool = False
    is_executable: bool = False
    inspected: bool = False
    inspection_note: str | None = None
    coverage_gap_reason: str | None = None


class ArtifactManifest(BaseModel):
    """Canonical description and integrity record for an acquired skill artifact."""

    artifact_id: str
    canonical_source: str
    source_type: SourceType
    source_url: str | None = None
    commit: str | None = None
    version: str | None = None
    skill_name: str
    limited_coverage: bool = False
    limited_coverage_reason: str | None = None
    acquired_at: datetime = Field(default_factory=utc_now)
    quarantine_path: str
    bundle_sha256: str
    file_count: int
    total_size_bytes: int
    files: list[FileEntry] = Field(default_factory=list)


class NormalizedFinding(BaseModel):
    """Normalized security finding preserving original scanner attribution."""

    finding_id: str
    scanner_name: str
    scanner_version: str = "unknown"
    original_rule_id: str
    category: str
    severity: Severity
    confidence: Confidence = Confidence.MEDIUM
    file_path: str | None = None
    line: int | None = None
    evidence: str = ""
    original_score: float | str | None = None
    recommendation: str = ""
    status: FindingStatus = FindingStatus.OPEN
    remediation: str = ""
    related_findings: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    is_blocking: bool = False
    manual_review_note: str | None = None


class EngineResult(BaseModel):
    """Execution result from a single independent security engine."""

    engine_name: str
    engine_version: str = "unknown"
    status: EngineStatus
    completed: bool = False
    coverage_ratio: float = 0.0
    original_score: float | str | None = None
    original_verdict: str | None = None
    findings: list[NormalizedFinding] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    duration_seconds: float = 0.0


class ProvenanceReport(BaseModel):
    """Distinct checks separating identity, integrity, build provenance, and posture."""

    publisher_identity: VerificationStatus = VerificationStatus.UNVERIFIED
    artifact_integrity: VerificationStatus = VerificationStatus.VERIFIED
    build_provenance: VerificationStatus = VerificationStatus.UNAVAILABLE
    repository_posture: VerificationStatus = VerificationStatus.UNAVAILABLE
    code_security_note: str = (
        "Valid signatures or repository scores are never proof of code safety."
    )
    scorecard_score: float | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    notes: list[str] = Field(default_factory=list)


class CompatibilityReport(BaseModel):
    """Evaluation of skill capabilities against the user's intended use case."""

    intended_use_case: str
    target_agent: str
    installation_scope: str
    status: CompatibilityStatus
    advertised_purpose: str | None = None
    detected_capabilities: list[str] = Field(default_factory=list)
    requires_external_network: bool = False
    external_urls: list[str] = Field(default_factory=list)
    dependencies_found: list[str] = Field(default_factory=list)
    credential_access_signals: list[str] = Field(default_factory=list)
    hooks_or_agents_found: list[str] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)
    note: str = "Compatibility does not imply security."


class BehavioralReport(BaseModel):
    """Result of isolated dynamic behavioral testing."""

    status: EngineStatus = EngineStatus.NOT_PERFORMED
    isolation_backend: str = "none"
    network_enabled: bool = False
    non_root: bool = False
    read_only_artifact: bool = True
    observed_events: list[str] = Field(default_factory=list)
    findings: list[NormalizedFinding] = Field(default_factory=list)
    reason: str = "No isolated sandbox backend is available on this host."


class PolicyEvaluation(BaseModel):
    """Deterministic verdict produced by the independent policy engine."""

    verdict: Verdict
    exit_code: int
    reasons: list[str] = Field(default_factory=list)
    blocking_finding_ids: list[str] = Field(default_factory=list)
    hold_finding_ids: list[str] = Field(default_factory=list)
    conflicts: list[str] = Field(default_factory=list)
    coverage_gaps: list[str] = Field(default_factory=list)
    policy_version: str = "1.0"
    evaluated_at: datetime = Field(default_factory=utc_now)


class EgressEvent(BaseModel):
    """Audit record for outbound network requests (allowed or blocked)."""

    timestamp: datetime = Field(default_factory=utc_now)
    privacy_mode: PrivacyMode
    destination: str
    data_class: str
    purpose: str
    allowed: bool
    reason: str


class ScanRecord(BaseModel):
    """Complete immutable record of a SkillGuard scan."""

    scan_id: str
    created_at: datetime = Field(default_factory=utc_now)
    privacy_mode: PrivacyMode
    artifact: ArtifactManifest
    provenance: ProvenanceReport
    compatibility: CompatibilityReport
    behavioral: BehavioralReport
    engines: list[EngineResult] = Field(default_factory=list)
    findings: list[NormalizedFinding] = Field(default_factory=list)
    conflicts: list[str] = Field(default_factory=list)
    policy: PolicyEvaluation
    egress_events: list[EgressEvent] = Field(default_factory=list)


class InstallationRecord(BaseModel):
    """Record of an exact verified artifact installed to an agent target."""

    installation_id: str
    scan_id: str
    skill_name: str
    target_agent: str
    scope: str
    destination_path: str
    bundle_sha256: str
    version: str | None = None
    source_url: str | None = None
    installed_at: datetime = Field(default_factory=utc_now)
    rollback_path: str | None = None
    status: str = "INSTALLED"
