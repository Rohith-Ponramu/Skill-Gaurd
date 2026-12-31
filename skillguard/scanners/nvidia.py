"""Subprocess adapter for NVIDIA SkillSpector (``NVIDIA/SkillSpector``).

License: Apache-2.0
Integration: Subprocess CLI invocation with ``--no-llm --format json`` capturing
stdout (avoids Windows ``--output`` secure-path restrictions).
Never fabricates results when unavailable or incomplete.
"""

from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from typing import Any

from skillguard.models import (
    Confidence,
    EngineResult,
    EngineStatus,
    NormalizedFinding,
    Severity,
)
from skillguard.privacy.controller import PrivacyController
from skillguard.privacy.redactor import redact_secrets
from skillguard.scanners.base import ScannerAdapter, map_severity
from skillguard.utils.subprocess_safe import resolve_executable, run_safe


class NvidiaSkillSpectorAdapter(ScannerAdapter):
    name = "nvidia-skillspector"

    def __init__(self, binary: str = "skillspector") -> None:
        self.binary = binary

    def detect(self) -> tuple[bool, str]:
        exe = resolve_executable(self.binary)
        if not exe:
            return False, f"Executable '{self.binary}' not found on PATH."
        res = run_safe([exe, "--version"], timeout=15)
        if res.returncode == 0 and (res.stdout or res.stderr).strip():
            return True, (res.stdout or res.stderr).strip().splitlines()[0]
        return True, "unknown"

    def scan(
        self,
        artifact_path: Path,
        privacy: PrivacyController,
        *,
        timeout: int = 180,
    ) -> EngineResult:
        available, info = self.detect()
        if not available:
            return EngineResult(
                engine_name=self.name,
                engine_version="unavailable",
                status=EngineStatus.UNAVAILABLE,
                completed=False,
                coverage_ratio=0.0,
                warnings=[
                    f"NVIDIA SkillSpector unavailable: {info}. "
                    "Install via: uv tool install --python 3.13 git+https://github.com/NVIDIA/skillspector.git"
                ],
            )

        exe = resolve_executable(self.binary) or self.binary
        start = time.monotonic()
        # Capture JSON on stdout to avoid Windows --output path restrictions.
        cmd = [exe, "scan", str(artifact_path), "--no-llm", "--format", "json"]
        res = run_safe(cmd, timeout=timeout)
        duration = time.monotonic() - start

        if res.timed_out:
            return EngineResult(
                engine_name=self.name,
                engine_version=info,
                status=EngineStatus.FAILED,
                completed=False,
                duration_seconds=duration,
                errors=[f"NVIDIA SkillSpector timed out after {timeout}s."],
            )

        payload = _parse_json_stdout(res.stdout)
        if payload is None:
            return EngineResult(
                engine_name=self.name,
                engine_version=info,
                status=EngineStatus.FAILED,
                completed=False,
                duration_seconds=duration,
                errors=[
                    f"NVIDIA SkillSpector returned exit code {res.returncode} without valid JSON output.",
                    redact_secrets(res.stderr.strip()[:500]),
                ],
            )

        return parse_nvidia_json(
            payload, engine_version=info, duration=duration, returncode=res.returncode
        )


def _parse_json_stdout(stdout: str) -> dict[str, Any] | None:
    text = stdout.strip()
    if not text:
        return None
    try:
        data = json.loads(text)
        return data if isinstance(data, dict) else None
    except json.JSONDecodeError:
        # Attempt to locate JSON object if banner text preceded it
        idx = text.find("{")
        if idx >= 0:
            try:
                data = json.loads(text[idx:])
                return data if isinstance(data, dict) else None
            except json.JSONDecodeError:
                return None
        return None


def parse_nvidia_json(
    payload: dict[str, Any],
    *,
    engine_version: str = "unknown",
    duration: float = 0.0,
    returncode: int = 0,
) -> EngineResult:
    """Parse NVIDIA SkillSpector structured JSON output preserving original scores."""
    raw_findings = payload.get("findings") or []
    risk_score = payload.get("risk_score")
    if risk_score is None and isinstance(payload.get("risk"), dict):
        risk_score = payload["risk"].get("score")
    verdict = payload.get("verdict") or payload.get("recommendation")
    if verdict is None and isinstance(payload.get("risk"), dict):
        verdict = payload["risk"].get("verdict")

    # Completeness / omission detection
    omissions = 0
    coverage_ratio = 1.0
    coverage_block = payload.get("coverage") or payload.get("skillspector_applicability") or {}
    if isinstance(coverage_block, dict):
        omissions = int(coverage_block.get("omitted", 0) or coverage_block.get("omissions", 0) or 0)
        inspected = coverage_block.get("inspected")
        total = coverage_block.get("total")
        if isinstance(inspected, int) and isinstance(total, int) and total > 0:
            coverage_ratio = inspected / total
    incomplete = bool(payload.get("incomplete", False) or omissions > 0 or coverage_ratio < 1.0)

    normalized: list[NormalizedFinding] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        sev = map_severity(str(item.get("severity", "INFO")))
        loc = item.get("location") or {}
        file_path = item.get("file_path") or (loc.get("file") if isinstance(loc, dict) else None)
        line = item.get("line") or (loc.get("line") if isinstance(loc, dict) else None)
        evidence = redact_secrets(
            str(item.get("evidence") or item.get("message") or item.get("description") or "")[:500]
        )
        normalized.append(
            NormalizedFinding(
                finding_id=f"nv-{uuid.uuid4().hex[:10]}",
                scanner_name="nvidia-skillspector",
                scanner_version=engine_version,
                original_rule_id=str(item.get("rule_id") or item.get("id") or "NV-UNKNOWN"),
                category=str(item.get("category") or "general"),
                severity=sev,
                confidence=Confidence.HIGH
                if sev in (Severity.CRITICAL, Severity.HIGH)
                else Confidence.MEDIUM,
                file_path=str(file_path) if file_path else None,
                line=int(line) if isinstance(line, int) else None,
                evidence=evidence,
                original_score=item.get("score", risk_score),
                recommendation=str(item.get("recommendation") or ""),
                remediation=str(item.get("remediation") or ""),
                is_blocking=sev in (Severity.CRITICAL, Severity.HIGH),
                tags=["nvidia-skillspector"],
            )
        )

    status = EngineStatus.INCOMPLETE if incomplete else EngineStatus.COMPLETED
    warnings: list[str] = []
    if incomplete:
        warnings.append(
            f"NVIDIA SkillSpector reported incomplete coverage (omissions={omissions})."
        )

    return EngineResult(
        engine_name="nvidia-skillspector",
        engine_version=engine_version,
        status=status,
        completed=not incomplete,
        coverage_ratio=coverage_ratio,
        original_score=risk_score,
        original_verdict=str(verdict) if verdict is not None else None,
        findings=normalized,
        warnings=warnings,
        duration_seconds=duration,
        metadata={"returncode": returncode, "omissions": omissions},
    )
