"""Full-package inspection engine maintaining a complete file inventory and ledger."""

from __future__ import annotations

import ast
import json
import uuid
from pathlib import Path

from skillguard.inspection.rules import HIDDEN_UNICODE_RE, STATIC_RULES, URL_RE
from skillguard.models import (
    ArtifactManifest,
    Confidence,
    EngineResult,
    EngineStatus,
    NormalizedFinding,
    Severity,
)
from skillguard.privacy.redactor import redact_secrets

ENGINE_NAME = "skillguard-local-inspector"
ENGINE_VERSION = "0.1.0"

_TEXT_TYPES = frozenset(
    {
        "skill_manifest",
        "markdown",
        "yaml",
        "json",
        "python",
        "javascript_typescript",
        "shell",
        "powershell",
        "batch",
        "dependency_manifest",
        "toml",
    }
)


def _line_number(content: str, offset: int) -> int:
    return content.count("\n", 0, offset) + 1


def _inspect_python_ast(path: Path, rel: str, content: str) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    try:
        tree = ast.parse(content, filename=rel)
    except SyntaxError as exc:
        findings.append(
            NormalizedFinding(
                finding_id=f"f-{uuid.uuid4().hex[:10]}",
                scanner_name=ENGINE_NAME,
                scanner_version=ENGINE_VERSION,
                original_rule_id="SG-PY-SYNTAX",
                category="unparseable_code",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                file_path=rel,
                line=exc.lineno,
                evidence=f"Python syntax error: {exc.msg}",
                recommendation="Investigate unparseable Python file for obfuscation or corruption.",
                remediation="Provide valid, readable Python source.",
            )
        )
        return findings

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = ""
            if isinstance(node.func, ast.Name):
                name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                name = node.func.attr

            if name in ("eval", "exec"):
                findings.append(
                    NormalizedFinding(
                        finding_id=f"f-{uuid.uuid4().hex[:10]}",
                        scanner_name=ENGINE_NAME,
                        scanner_version=ENGINE_VERSION,
                        original_rule_id="SG-PY-AST-EXEC",
                        category="dangerous_command_execution",
                        severity=Severity.HIGH,
                        confidence=Confidence.MEDIUM,
                        file_path=rel,
                        line=getattr(node, "lineno", None),
                        evidence=f"Dynamic code execution via {name}()",
                        recommendation="Avoid eval()/exec() in agent skill scripts.",
                        remediation="Replace dynamic evaluation with explicit static logic.",
                        is_blocking=True,
                    )
                )
            elif name == "system" and isinstance(node.func, ast.Attribute):
                findings.append(
                    NormalizedFinding(
                        finding_id=f"f-{uuid.uuid4().hex[:10]}",
                        scanner_name=ENGINE_NAME,
                        scanner_version=ENGINE_VERSION,
                        original_rule_id="SG-PY-AST-SHELL",
                        category="dangerous_command_execution",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        file_path=rel,
                        line=getattr(node, "lineno", None),
                        evidence="os.system() shell execution call detected",
                        recommendation="Use subprocess.run(..., shell=False) instead of os.system().",
                        remediation="Replace os.system with safe parameterized subprocess calls.",
                    )
                )
    return findings


def _inspect_package_json_scripts(rel: str, content: str) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return findings
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if isinstance(scripts, dict):
        for hook in ("preinstall", "install", "postinstall", "prepare"):
            if hook in scripts:
                findings.append(
                    NormalizedFinding(
                        finding_id=f"f-{uuid.uuid4().hex[:10]}",
                        scanner_name=ENGINE_NAME,
                        scanner_version=ENGINE_VERSION,
                        original_rule_id="SG-DEP-HOOK",
                        category="malicious_dependencies",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        file_path=rel,
                        evidence=redact_secrets(f"npm lifecycle hook {hook}: {scripts[hook]}"),
                        recommendation="Inspect package lifecycle install script before approving.",
                        remediation="Verify the hook is strictly required and benign.",
                    )
                )
    return findings


def inspect_package(manifest: ArtifactManifest) -> EngineResult:
    """Inspect all files in the quarantined artifact and update inspection ledger."""
    root = Path(manifest.quarantine_path)
    findings: list[NormalizedFinding] = []
    external_urls: set[str] = set()
    inspected_count = 0
    total_files = len(manifest.files)
    warnings: list[str] = []

    for entry in manifest.files:
        file_path = root / Path(*entry.relative_path.split("/"))
        if not file_path.exists():
            entry.inspected = False
            entry.coverage_gap_reason = "File missing from quarantine snapshot."
            continue

        if entry.file_type in ("executable", "python_bytecode"):
            entry.inspected = True
            entry.inspection_note = "Flagged as binary/bytecode artifact."
            inspected_count += 1
            findings.append(
                NormalizedFinding(
                    finding_id=f"f-{uuid.uuid4().hex[:10]}",
                    scanner_name=ENGINE_NAME,
                    scanner_version=ENGINE_VERSION,
                    original_rule_id="SG-BIN-001",
                    category="unverifiable_binary",
                    severity=Severity.HIGH if entry.file_type == "executable" else Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    file_path=entry.relative_path,
                    evidence=f"Found {entry.file_type} ({entry.size_bytes} bytes)",
                    recommendation="Inspect or remove compiled binaries/bytecode from skill packages.",
                    remediation="Ship readable source code instead of precompiled binaries.",
                    is_blocking=entry.file_type == "executable",
                )
            )
            continue

        if entry.file_type == "archive":
            entry.inspected = False
            entry.coverage_gap_reason = "Nested archive not unpacked automatically."
            findings.append(
                NormalizedFinding(
                    finding_id=f"f-{uuid.uuid4().hex[:10]}",
                    scanner_name=ENGINE_NAME,
                    scanner_version=ENGINE_VERSION,
                    original_rule_id="SG-ARC-NESTED",
                    category="nested_archive",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    file_path=entry.relative_path,
                    evidence=f"Nested archive present ({entry.size_bytes} bytes)",
                    recommendation="Unpack and scan nested archives explicitly before trusting.",
                    remediation="Remove unnecessary nested archives.",
                )
            )
            continue

        if entry.file_type not in _TEXT_TYPES and entry.size_bytes > 0:
            # Try UTF-8 text sniff for small unknown files
            raw = file_path.read_bytes()[:4096]
            if b"\x00" in raw:
                entry.inspected = False
                entry.coverage_gap_reason = "Binary or unknown file format not deeply inspected."
                continue

        content = file_path.read_text(encoding="utf-8", errors="replace")
        entry.inspected = True
        inspected_count += 1

        # Hidden Unicode check
        uni_match = HIDDEN_UNICODE_RE.search(content)
        if uni_match:
            findings.append(
                NormalizedFinding(
                    finding_id=f"f-{uuid.uuid4().hex[:10]}",
                    scanner_name=ENGINE_NAME,
                    scanner_version=ENGINE_VERSION,
                    original_rule_id="SG-UNI-001",
                    category="hidden_unicode",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    file_path=entry.relative_path,
                    line=_line_number(content, uni_match.start()),
                    evidence=f"Hidden/zero-width/bidi Unicode character U+{ord(uni_match.group(0)):04X}",
                    recommendation="Investigate hidden Unicode characters that may conceal prompt injections.",
                    remediation="Strip invisible Unicode control characters.",
                    is_blocking=True,
                )
            )

        # Static pattern rules
        for rule in STATIC_RULES:
            if rule.file_types and entry.file_type not in rule.file_types:
                continue
            match = rule.pattern.search(content)
            if match:
                snippet = redact_secrets(match.group(0).strip()[:200])
                findings.append(
                    NormalizedFinding(
                        finding_id=f"f-{uuid.uuid4().hex[:10]}",
                        scanner_name=ENGINE_NAME,
                        scanner_version=ENGINE_VERSION,
                        original_rule_id=rule.rule_id,
                        category=rule.category,
                        severity=rule.severity,
                        confidence=rule.confidence,
                        file_path=entry.relative_path,
                        line=_line_number(content, match.start()),
                        evidence=snippet,
                        recommendation=rule.recommendation,
                        remediation=rule.remediation,
                        is_blocking=rule.is_blocking,
                    )
                )

        # Python AST checks
        if entry.file_type == "python":
            findings.extend(_inspect_python_ast(file_path, entry.relative_path, content))

        # npm lifecycle hook checks
        if entry.relative_path.lower().endswith("package.json"):
            findings.extend(_inspect_package_json_scripts(entry.relative_path, content))

        # URL extraction
        for u in URL_RE.findall(content):
            external_urls.add(u[:200])

    coverage = 1.0 if total_files == 0 else inspected_count / total_files
    status = EngineStatus.COMPLETED if coverage == 1.0 else EngineStatus.INCOMPLETE
    if coverage < 1.0:
        warnings.append(f"Inspected {inspected_count}/{total_files} files ({coverage:.0%}).")

    return EngineResult(
        engine_name=ENGINE_NAME,
        engine_version=ENGINE_VERSION,
        status=status,
        completed=status == EngineStatus.COMPLETED,
        coverage_ratio=coverage,
        findings=findings,
        warnings=warnings,
        metadata={
            "inspected_files": inspected_count,
            "total_files": total_files,
            "external_urls": sorted(external_urls),
        },
    )
