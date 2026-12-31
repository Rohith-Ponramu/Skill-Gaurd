"""Independent PASS / HOLD / BLOCK policy enforcement engine.

Guarantees:
- Confirmed malicious / critical / blocking high findings ALWAYS yield BLOCK.
- Ordinary configuration overrides CANNOT bypass confirmed malicious BLOCK rules.
- Unknown, incomplete, failed, or missing required checks yield HOLD (never PASS).
- The AI model never authorizes or overrides this engine.
"""

from __future__ import annotations

from skillguard.config import PolicyConfig
from skillguard.models import (
    ArtifactManifest,
    BehavioralReport,
    CompatibilityReport,
    CompatibilityStatus,
    EngineResult,
    EngineStatus,
    FindingStatus,
    NormalizedFinding,
    PolicyEvaluation,
    ProvenanceReport,
    Severity,
    Verdict,
    VerificationStatus,
)

EXIT_PASS = 0
EXIT_HOLD = 1
EXIT_BLOCK = 2
EXIT_ERROR = 3

_ALWAYS_BLOCK_CATEGORIES = frozenset(
    {
        "credential_harvesting",
        "data_exfiltration",
        "reverse_shell",
        "destructive_behavior",
    }
)


def evaluate_policy(
    manifest: ArtifactManifest,
    engines: list[EngineResult],
    findings: list[NormalizedFinding],
    provenance: ProvenanceReport,
    compatibility: CompatibilityReport,
    behavioral: BehavioralReport,
    conflicts: list[str],
    config: PolicyConfig,
) -> PolicyEvaluation:
    """Compute a deterministic PASS, HOLD, or BLOCK verdict."""
    block_reasons: list[str] = []
    hold_reasons: list[str] = []
    blocking_ids: list[str] = []
    hold_ids: list[str] = []
    coverage_gaps: list[str] = []

    # 1. Integrity check — tampered/compromised artifacts ALWAYS BLOCK
    if provenance.artifact_integrity == VerificationStatus.FAILED:
        block_reasons.append(
            "Artifact integrity verification FAILED (hash mismatch or missing snapshot)."
        )

    # 2. Findings evaluation
    for f in findings:
        is_accepted = f.status in (
            FindingStatus.REVIEWED_ACCEPTED,
            FindingStatus.FALSE_POSITIVE_ANNOTATED,
        )

        # Confirmed critical/malicious categories cannot be bypassed by config or manual accept
        if f.category in _ALWAYS_BLOCK_CATEGORIES or (
            f.severity == Severity.CRITICAL and not is_accepted
        ):
            block_reasons.append(
                f"Blocking finding {f.original_rule_id} ({f.severity.value} / {f.category}) in {f.file_path or 'package'}."
            )
            blocking_ids.append(f.finding_id)
            continue

        if is_accepted:
            continue

        if f.is_blocking or f.severity in (Severity.CRITICAL, Severity.HIGH):
            block_reasons.append(
                f"Unresolved {f.severity.value} blocking finding {f.original_rule_id} ({f.category})."
            )
            blocking_ids.append(f.finding_id)
        elif f.severity == Severity.MEDIUM and config.hold_on_medium_findings:
            hold_reasons.append(
                f"Unresolved MEDIUM finding {f.original_rule_id} ({f.category}) requires review."
            )
            hold_ids.append(f.finding_id)

    # 3. File-level coverage gaps
    uninspected = [e.relative_path for e in manifest.files if not e.inspected]
    if uninspected:
        msg = f"{len(uninspected)} file(s) were not deeply inspected: {', '.join(uninspected[:5])}"
        coverage_gaps.append(msg)
        if config.hold_on_coverage_gaps:
            hold_reasons.append(msg)

    if manifest.limited_coverage and config.hold_on_limited_coverage:
        msg = manifest.limited_coverage_reason or "Artifact provides limited coverage."
        coverage_gaps.append(msg)
        hold_reasons.append(msg)

    # 4. Engine completeness & required scanners
    engine_map = {e.engine_name: e for e in engines}
    for eng in engines:
        if eng.status == EngineStatus.FAILED:
            hold_reasons.append(f"Engine '{eng.engine_name}' FAILED during scan.")
        elif eng.status == EngineStatus.INCOMPLETE:
            hold_reasons.append(f"Engine '{eng.engine_name}' reported INCOMPLETE analysis.")
        elif (
            eng.status == EngineStatus.COMPLETED and eng.coverage_ratio < config.min_coverage_ratio
        ):
            hold_reasons.append(
                f"Engine '{eng.engine_name}' coverage {eng.coverage_ratio:.0%} below minimum {config.min_coverage_ratio:.0%}."
            )

    if config.require_nvidia_scanner:
        nv = engine_map.get("nvidia-skillspector")
        if nv is None or nv.status != EngineStatus.COMPLETED:
            hold_reasons.append("Required NVIDIA SkillSpector scan did not complete.")

    if config.require_cisco_scanner:
        cs = engine_map.get("cisco-skill-scanner")
        if cs is None or cs.status != EngineStatus.COMPLETED:
            hold_reasons.append("Required Cisco Skill Scanner scan did not complete.")

    # 5. Provenance policy
    if (
        config.require_verified_provenance
        and provenance.build_provenance != VerificationStatus.VERIFIED
    ):
        hold_reasons.append(
            "Verified build provenance is required by policy but unavailable/unverified."
        )

    # 6. Behavioral testing policy
    if config.require_behavioral_testing and behavioral.status != EngineStatus.COMPLETED:
        hold_reasons.append(
            "Isolated behavioral testing is required by policy but was NOT PERFORMED."
        )

    # 7. Use-case compatibility policy
    if compatibility.status == CompatibilityStatus.MISMATCH:
        hold_reasons.append("Use-case compatibility returned MISMATCH.")
    elif (
        compatibility.status == CompatibilityStatus.OVERPRIVILEGED and config.hold_on_overprivileged
    ):
        hold_reasons.append("Use-case compatibility returned OVERPRIVILEGED.")
    elif (
        compatibility.status == CompatibilityStatus.UNKNOWN and config.hold_on_unknown_compatibility
    ):
        hold_reasons.append("Use-case compatibility returned UNKNOWN.")

    # 8. Scanner conflicts
    if conflicts:
        hold_reasons.extend(conflicts)

    # Final deterministic decision
    if block_reasons:
        return PolicyEvaluation(
            verdict=Verdict.BLOCK,
            exit_code=EXIT_BLOCK,
            reasons=block_reasons + hold_reasons,
            blocking_finding_ids=blocking_ids,
            hold_finding_ids=hold_ids,
            conflicts=conflicts,
            coverage_gaps=coverage_gaps,
        )

    if hold_reasons:
        return PolicyEvaluation(
            verdict=Verdict.HOLD,
            exit_code=EXIT_HOLD,
            reasons=hold_reasons,
            blocking_finding_ids=[],
            hold_finding_ids=hold_ids,
            conflicts=conflicts,
            coverage_gaps=coverage_gaps,
        )

    return PolicyEvaluation(
        verdict=Verdict.PASS,
        exit_code=EXIT_PASS,
        reasons=["All mandatory checks completed with no unresolved blocking or medium findings."],
        blocking_finding_ids=[],
        hold_finding_ids=[],
        conflicts=[],
        coverage_gaps=[],
    )
