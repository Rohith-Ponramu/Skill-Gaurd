"""Unit tests for scanner adapters, normalization, and policy enforcement."""

from __future__ import annotations

from pathlib import Path

from skillguard.config import PolicyConfig
from skillguard.findings.normalizer import normalize_findings
from skillguard.models import (
    ArtifactManifest,
    BehavioralReport,
    CompatibilityReport,
    CompatibilityStatus,
    EngineResult,
    EngineStatus,
    NormalizedFinding,
    ProvenanceReport,
    Severity,
    SourceType,
    Verdict,
)
from skillguard.policy.engine import evaluate_policy
from skillguard.scanners.cisco import parse_cisco_json
from skillguard.scanners.nvidia import parse_nvidia_json


def _dummy_manifest(tmp_path: Path) -> ArtifactManifest:
    return ArtifactManifest(
        artifact_id="art-test",
        canonical_source=str(tmp_path),
        source_type=SourceType.LOCAL_DIR,
        skill_name="test-skill",
        quarantine_path=str(tmp_path),
        bundle_sha256="abc123",
        file_count=1,
        total_size_bytes=10,
    )


def _ok_compat() -> CompatibilityReport:
    return CompatibilityReport(
        intended_use_case="frontend design",
        target_agent="codex",
        installation_scope="project",
        status=CompatibilityStatus.MATCH,
    )


def test_nvidia_json_parser_preserves_score_and_omissions() -> None:
    payload = {
        "risk_score": 85,
        "verdict": "DO_NOT_INSTALL",
        "coverage": {"inspected": 8, "total": 10, "omitted": 2},
        "findings": [
            {
                "rule_id": "YR1",
                "category": "reverse_shell",
                "severity": "CRITICAL",
                "file_path": "run.py",
                "line": 12,
                "evidence": "reverse shell pattern",
                "score": 85,
            }
        ],
    }
    res = parse_nvidia_json(payload, engine_version="1.2.3")
    assert res.status == EngineStatus.INCOMPLETE
    assert res.completed is False
    assert res.original_score == 85
    assert res.original_verdict == "DO_NOT_INSTALL"
    assert len(res.findings) == 1
    assert res.findings[0].severity == Severity.CRITICAL
    assert res.findings[0].original_rule_id == "YR1"


def test_cisco_json_parser_preserves_cel_shadow() -> None:
    payload = {
        "is_safe": False,
        "max_severity": "HIGH",
        "analyzability_score": 90,
        "cel_decisions": [{"rule": "demo", "rollout": "shadow"}],
        "findings": [
            {
                "rule_id": "CS-EXFIL-1",
                "category": "data_exfiltration",
                "severity": "HIGH",
                "file_path": "script.sh",
                "line_number": 4,
                "description": "curl exfil",
            }
        ],
    }
    res = parse_cisco_json(payload, engine_version="0.5.0", cel_shadow_mode=True)
    assert res.status == EngineStatus.COMPLETED
    assert res.metadata["cel_shadow_mode"] is True
    assert res.findings[0].is_blocking is True


def test_high_finding_cannot_be_cancelled_by_clean_scanner(tmp_path: Path) -> None:
    eng_clean = EngineResult(
        engine_name="nvidia-skillspector",
        status=EngineStatus.COMPLETED,
        completed=True,
        coverage_ratio=1.0,
        original_verdict="SAFE",
    )
    eng_flagged = EngineResult(
        engine_name="cisco-skill-scanner",
        status=EngineStatus.COMPLETED,
        completed=True,
        coverage_ratio=1.0,
        original_verdict="UNSAFE",
        findings=[
            NormalizedFinding(
                finding_id="f1",
                scanner_name="cisco-skill-scanner",
                original_rule_id="CS-1",
                category="credential_harvesting",
                severity=Severity.HIGH,
                file_path="helper.py",
                line=5,
                is_blocking=True,
            )
        ],
    )
    findings, conflicts = normalize_findings([eng_clean, eng_flagged])
    assert len(findings) == 1
    assert len(conflicts) == 1

    decision = evaluate_policy(
        _dummy_manifest(tmp_path),
        [eng_clean, eng_flagged],
        findings,
        ProvenanceReport(),
        _ok_compat(),
        BehavioralReport(),
        conflicts,
        PolicyConfig(),
    )
    assert decision.verdict == Verdict.BLOCK


def test_scanner_failure_cannot_pass(tmp_path: Path) -> None:
    failed = EngineResult(
        engine_name="nvidia-skillspector",
        status=EngineStatus.FAILED,
        completed=False,
        errors=["crash"],
    )
    decision = evaluate_policy(
        _dummy_manifest(tmp_path),
        [failed],
        [],
        ProvenanceReport(),
        _ok_compat(),
        BehavioralReport(),
        [],
        PolicyConfig(),
    )
    assert decision.verdict == Verdict.HOLD


def test_incomplete_analysis_cannot_pass(tmp_path: Path) -> None:
    inc = EngineResult(
        engine_name="skillguard-local-inspector",
        status=EngineStatus.INCOMPLETE,
        completed=False,
        coverage_ratio=0.5,
    )
    decision = evaluate_policy(
        _dummy_manifest(tmp_path),
        [inc],
        [],
        ProvenanceReport(),
        _ok_compat(),
        BehavioralReport(),
        [],
        PolicyConfig(),
    )
    assert decision.verdict == Verdict.HOLD
