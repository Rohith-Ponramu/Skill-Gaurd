"""Subprocess adapter for Cisco AI Defense Skill Scanner (``cisco-ai-defense/skill-scanner``).

License: Apache-2.0
Integration: Deterministic local analyzers by default (no LLM/cloud flags unless
explicitly authorized). Preserves CEL shadow-mode metadata without erasing
confirmed findings.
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


class CiscoSkillScannerAdapter(ScannerAdapter):
    name = "cisco-skill-scanner"

    def __init__(self, binary: str = "skill-scanner", *, enable_cel_shadow: bool = True) -> None:
        self.binary = binary
        self.enable_cel_shadow = enable_cel_shadow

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
                    f"Cisco Skill Scanner unavailable: {info}. "
                    "Install via: pip install skill-scanner"
                ],
            )

        exe = resolve_executable(self.binary) or self.binary
        start = time.monotonic()
        # Deterministic local-only invocation: no --use-llm, --use-virustotal, --use-aidefense
        cmd = [
            exe,
            "scan",
            str(artifact_path),
            "--format",
            "json",
            "--policy",
            "balanced",
            "--use-behavioral",
            "--use-trigger",
        ]
        res = run_safe(cmd, timeout=timeout)
        duration = time.monotonic() - start

        if res.timed_out:
            return EngineResult(
                engine_name=self.name,
                engine_version=info,
                status=EngineStatus.FAILED,
                completed=False,
                duration_seconds=duration,
                errors=[f"Cisco Skill Scanner timed out after {timeout}s."],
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
                    f"Cisco Skill Scanner returned exit code {res.returncode} without valid JSON output.",
                    redact_secrets(res.stderr.strip()[:500]),
                ],
            )

        return parse_cisco_json(
            payload,
            engine_version=info,
            duration=duration,
            returncode=res.returncode,
            cel_shadow_mode=self.enable_cel_shadow,
        )


def _parse_json_stdout(stdout: str) -> dict[str, Any] | None:
    text = stdout.strip()
    if not text:
        return None
    try:
        data = json.loads(text)
        return data if isinstance(data, dict) else None
    except json.JSONDecodeError:
        idx = text.find("{")
        if idx >= 0:
            try:
                data = json.loads(text[idx:])
                return data if isinstance(data, dict) else None
            except json.JSONDecodeError:
                return None
        return None


def parse_cisco_json(
    payload: dict[str, Any],
    *,
    engine_version: str = "unknown",
    duration: float = 0.0,
    returncode: int = 0,
    cel_shadow_mode: bool = True,
) -> EngineResult:
    """Parse Cisco Skill Scanner JSON output while keeping CEL in shadow mode."""
    raw_findings = payload.get("findings") or []
    is_safe = payload.get("is_safe")
    max_severity = payload.get("max_severity")
    analyzability = payload.get("analyzability_score")
    analyzer_errors = payload.get("analyzer_errors") or payload.get("errors") or []

    normalized: list[NormalizedFinding] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        sev = map_severity(str(item.get("severity", "INFO")))
        file_path = item.get("file_path") or item.get("file")
        line = item.get("line_number") or item.get("line")
        evidence = redact_secrets(
            str(item.get("snippet") or item.get("description") or item.get("title") or "")[:500]
        )
        normalized.append(
            NormalizedFinding(
                finding_id=f"cs-{uuid.uuid4().hex[:10]}",
                scanner_name="cisco-skill-scanner",
                scanner_version=engine_version,
                original_rule_id=str(item.get("rule_id") or item.get("id") or "CS-UNKNOWN"),
                category=str(item.get("category") or "general"),
                severity=sev,
                confidence=Confidence.HIGH
                if sev in (Severity.CRITICAL, Severity.HIGH)
                else Confidence.MEDIUM,
                file_path=str(file_path) if file_path else None,
                line=int(line) if isinstance(line, int) else None,
                evidence=evidence,
                original_score=item.get("score", max_severity),
                recommendation=str(item.get("remediation") or item.get("title") or ""),
                remediation=str(item.get("remediation") or ""),
                is_blocking=sev in (Severity.CRITICAL, Severity.HIGH),
                tags=["cisco-skill-scanner"],
            )
        )

    incomplete = bool(analyzer_errors)
    status = EngineStatus.INCOMPLETE if incomplete else EngineStatus.COMPLETED
    warnings: list[str] = []
    if incomplete:
        warnings.append(f"Cisco Skill Scanner reported {len(analyzer_errors)} analyzer error(s).")

    verdict = None
    if is_safe is True:
        verdict = "SAFE"
    elif is_safe is False:
        verdict = "UNSAFE"

    coverage_ratio = (
        float(analyzability) / 100.0
        if isinstance(analyzability, (int, float)) and analyzability > 1
        else (
            float(analyzability)
            if isinstance(analyzability, (int, float))
            else (0.5 if incomplete else 1.0)
        )
    )

    return EngineResult(
        engine_name="cisco-skill-scanner",
        engine_version=engine_version,
        status=status,
        completed=not incomplete,
        coverage_ratio=max(0.0, min(1.0, coverage_ratio)),
        original_score=max_severity,
        original_verdict=verdict,
        findings=normalized,
        warnings=warnings,
        errors=[str(e) for e in analyzer_errors],
        duration_seconds=duration,
        metadata={
            "returncode": returncode,
            "cel_shadow_mode": cel_shadow_mode,
            "cel_decisions": payload.get("cel_decisions", []),
            "analyzability_score": analyzability,
        },
    )
