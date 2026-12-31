"""Render SkillGuard scan records as JSON, Markdown, SARIF 2.1.0, or text."""

from __future__ import annotations

import json
from typing import Any

from skillguard import __version__
from skillguard.models import ScanRecord, Severity
from skillguard.privacy.redactor import redact_secrets


def _sarif_level(severity: Severity) -> str:
    if severity in (Severity.CRITICAL, Severity.HIGH):
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def render_json(scan: ScanRecord) -> str:
    return redact_secrets(scan.model_dump_json(indent=2))


def render_markdown(scan: ScanRecord) -> str:
    lines: list[str] = [
        f"# SkillGuard Report: `{scan.artifact.skill_name}`",
        "",
        f"- **Scan ID**: `{scan.scan_id}`",
        f"- **Verdict**: **{scan.policy.verdict.value}** (exit code `{scan.policy.exit_code}`)",
        f"- **Privacy Mode**: `{scan.privacy_mode.value}`",
        f"- **Source**: `{scan.artifact.canonical_source}`",
        f"- **Bundle SHA-256**: `{scan.artifact.bundle_sha256}`",
        f"- **Files**: {scan.artifact.file_count} ({scan.artifact.total_size_bytes} bytes)",
        f"- **Compatibility**: `{scan.compatibility.status.value}` (target: `{scan.compatibility.target_agent}`, scope: `{scan.compatibility.installation_scope}`)",
        f"- **Behavioral Analysis**: `{scan.behavioral.status.value}` — {scan.behavioral.reason}",
        "",
        "## Policy Reasons",
    ]
    for r in scan.policy.reasons:
        lines.append(f"- {redact_secrets(r)}")

    lines.extend(
        [
            "",
            "## Engine Status",
            "",
            "| Engine | Version | Status | Coverage | Original Score | Original Verdict |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for eng in scan.engines:
        lines.append(
            f"| `{eng.engine_name}` | `{eng.engine_version}` | `{eng.status.value}` | {eng.coverage_ratio:.0%} | `{eng.original_score}` | `{eng.original_verdict}` |"
        )

    lines.extend(["", "## Findings", ""])
    if not scan.findings:
        lines.append("No findings recorded.")
    else:
        lines.append("| Severity | Rule ID | Scanner | Category | Location | Evidence |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for f in scan.findings:
            loc = f"{f.file_path or '-'}:{f.line or '-'}"
            ev = redact_secrets(f.evidence).replace("|", "\\|").replace("\n", " ")[:120]
            lines.append(
                f"| `{f.severity.value}` | `{f.original_rule_id}` | `{f.scanner_name}` | `{f.category}` | `{loc}` | {ev} |"
            )

    lines.extend(
        [
            "",
            "## Provenance",
            f"- Publisher Identity: `{scan.provenance.publisher_identity.value}`",
            f"- Artifact Integrity: `{scan.provenance.artifact_integrity.value}`",
            f"- Build Provenance: `{scan.provenance.build_provenance.value}`",
            f"- Repository Posture: `{scan.provenance.repository_posture.value}` (Scorecard: `{scan.provenance.scorecard_score}`)",
            f"- Note: {scan.provenance.code_security_note}",
            "",
        ]
    )
    return "\n".join(lines)


def render_sarif(scan: ScanRecord) -> str:
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in scan.findings:
        rule_id = f"{f.scanner_name}:{f.original_rule_id}"
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": f"{f.category} ({f.original_rule_id})"},
                "defaultConfiguration": {"level": _sarif_level(f.severity)},
            }
        loc: dict[str, Any] = {}
        if f.file_path:
            phys: dict[str, Any] = {"artifactLocation": {"uri": f.file_path}}
            if f.line:
                phys["region"] = {"startLine": f.line}
            loc = {"physicalLocation": phys}
        results.append(
            {
                "ruleId": rule_id,
                "level": _sarif_level(f.severity),
                "message": {"text": redact_secrets(f.evidence or f.recommendation or f.category)},
                "locations": [loc] if loc else [],
                "properties": {
                    "scanner": f.scanner_name,
                    "original_rule_id": f.original_rule_id,
                    "severity": f.severity.value,
                    "original_score": f.original_score,
                    "is_blocking": f.is_blocking,
                },
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SkillGuard",
                        "version": __version__,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
                "properties": {
                    "scan_id": scan.scan_id,
                    "verdict": scan.policy.verdict.value,
                    "bundle_sha256": scan.artifact.bundle_sha256,
                },
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def render_report(scan: ScanRecord, fmt: str = "markdown") -> str:
    norm = fmt.strip().lower()
    if norm == "json":
        return render_json(scan)
    if norm == "sarif":
        return render_sarif(scan)
    if norm in ("md", "markdown"):
        return render_markdown(scan)
    raise ValueError(f"Unsupported report format: {fmt!r} (expected json, markdown, or sarif).")
