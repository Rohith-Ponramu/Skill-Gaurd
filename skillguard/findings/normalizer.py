"""Findings normalization engine.

Rules:
- Preserve every scanner's original score, rule ID, and attribution.
- Do NOT average scanner scores.
- Deduplicate only equivalent findings (same file, line, normalized category).
- Never suppress a positive finding because another scanner did not detect it.
- Record scanner verdict conflicts explicitly.
"""

from __future__ import annotations

from skillguard.intelligence.snyk_taxonomy import map_to_snyk_taxonomy
from skillguard.models import EngineResult, EngineStatus, NormalizedFinding, Severity

_SEV_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def normalize_findings(
    engine_results: list[EngineResult],
) -> tuple[list[NormalizedFinding], list[str]]:
    """Aggregate findings across engines, preserving attribution and surfacing conflicts."""
    deduped: dict[tuple[str, int | None, str], NormalizedFinding] = {}
    passthrough: list[NormalizedFinding] = []

    for engine in engine_results:
        for finding in engine.findings:
            copy = finding.model_copy(deep=True)
            taxonomy_cat = map_to_snyk_taxonomy(copy.category)
            if taxonomy_cat not in copy.tags:
                copy.tags.append(f"taxonomy:{taxonomy_cat}")

            if copy.file_path is None:
                passthrough.append(copy)
                continue

            key = (copy.file_path.replace("\\", "/"), copy.line, taxonomy_cat)
            existing = deduped.get(key)
            if existing is None:
                deduped[key] = copy
            else:
                # Link equivalent findings; keep highest severity & blocking flag
                existing.related_findings.append(copy.finding_id)
                existing.tags = sorted(
                    set(
                        existing.tags
                        + copy.tags
                        + [f"also:{copy.scanner_name}:{copy.original_rule_id}"]
                    )
                )
                if _SEV_RANK[copy.severity] > _SEV_RANK[existing.severity]:
                    # Promote severity without losing original finding reference
                    existing.severity = copy.severity
                if copy.is_blocking:
                    existing.is_blocking = True
                if existing.original_score is None and copy.original_score is not None:
                    existing.original_score = copy.original_score

    combined = list(deduped.values()) + passthrough
    combined.sort(key=lambda f: (-_SEV_RANK[f.severity], f.file_path or "", f.line or 0))

    conflicts = detect_conflicts(engine_results)
    return combined, conflicts


def detect_conflicts(engine_results: list[EngineResult]) -> list[str]:
    """Identify explicit disagreements between independent completed scanners."""
    conflicts: list[str] = []
    completed = [e for e in engine_results if e.status == EngineStatus.COMPLETED]
    if len(completed) < 2:
        return conflicts

    flagged_engines = [
        e.engine_name
        for e in completed
        if any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in e.findings)
        or (e.original_verdict or "").upper() in ("UNSAFE", "DO_NOT_INSTALL", "BLOCK")
    ]
    clean_engines = [
        e.engine_name
        for e in completed
        if not any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in e.findings)
        and (e.original_verdict or "").upper() in ("", "SAFE", "PASS")
    ]

    if flagged_engines and clean_engines:
        conflicts.append(
            f"Scanner disagreement: {flagged_engines} reported high/critical/unsafe findings "
            f"while {clean_engines} did not. Positive findings are NEVER cancelled."
        )
    return conflicts
