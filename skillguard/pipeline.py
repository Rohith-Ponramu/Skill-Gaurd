"""End-to-end scan orchestration pipeline (never installs anything)."""

from __future__ import annotations

import uuid
from pathlib import Path

from skillguard.acquisition.engine import acquire_source
from skillguard.compatibility.evaluator import evaluate_compatibility
from skillguard.config import SkillGuardConfig
from skillguard.findings.normalizer import normalize_findings
from skillguard.inspection.inspector import inspect_package
from skillguard.intelligence.osv import analyze_dependencies
from skillguard.models import PrivacyMode, ScanRecord
from skillguard.policy.engine import evaluate_policy
from skillguard.privacy.controller import PrivacyController
from skillguard.provenance.verifier import verify_provenance
from skillguard.sandbox.runner import run_behavioral_analysis
from skillguard.scanners.cisco import CiscoSkillScannerAdapter
from skillguard.scanners.nvidia import NvidiaSkillSpectorAdapter


def execute_scan(
    source: str,
    config: SkillGuardConfig,
    *,
    use_case: str = "",
    agent: str = "codex",
    scope: str = "project",
    ref: str | None = None,
    privacy_mode: PrivacyMode | None = None,
) -> ScanRecord:
    """Acquire, inspect, scan, evaluate policy, and return an immutable ScanRecord."""
    mode = privacy_mode or config.privacy_mode
    privacy = PrivacyController(mode=mode)

    manifest = acquire_source(source, config, privacy, ref=ref)
    quarantine_path = Path(manifest.quarantine_path)

    local_result = inspect_package(manifest)
    dep_result = analyze_dependencies(manifest, privacy, offline_db_path=config.offline_osv_db_path)
    nv_result = NvidiaSkillSpectorAdapter(config.nvidia_scanner_bin).scan(quarantine_path, privacy)
    cs_result = CiscoSkillScannerAdapter(
        config.cisco_scanner_bin,
        enable_cel_shadow=config.enable_cisco_cel_shadow,
    ).scan(quarantine_path, privacy)

    engines = [local_result, dep_result, nv_result, cs_result]
    findings, conflicts = normalize_findings(engines)

    provenance = verify_provenance(manifest, privacy)
    compatibility = evaluate_compatibility(
        manifest,
        findings,
        intended_use_case=use_case,
        target_agent=agent,
        installation_scope=scope,
        external_urls=local_result.metadata.get("external_urls", []),
    )
    behavioral = run_behavioral_analysis(quarantine_path, allow_network=False)

    policy = evaluate_policy(
        manifest,
        engines,
        findings,
        provenance,
        compatibility,
        behavioral,
        conflicts,
        config.policy,
    )

    return ScanRecord(
        scan_id=f"scan-{uuid.uuid4().hex[:12]}",
        privacy_mode=mode,
        artifact=manifest,
        provenance=provenance,
        compatibility=compatibility,
        behavioral=behavioral,
        engines=engines,
        findings=findings,
        conflicts=conflicts,
        policy=policy,
        egress_events=list(privacy.events),
    )
