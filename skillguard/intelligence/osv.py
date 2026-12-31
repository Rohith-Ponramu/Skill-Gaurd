"""Dependency manifest parsing, pinning checks, and OSV.dev vulnerability analysis."""

from __future__ import annotations

import json
import re
import urllib.request
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from skillguard.models import (
    ArtifactManifest,
    Confidence,
    EngineResult,
    EngineStatus,
    NormalizedFinding,
    Severity,
)
from skillguard.privacy.controller import PrivacyController

OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
_REQ_PIN_RE = re.compile(r"^([A-Za-z0-9_.\-]+)\s*(==|~=|>=|<=|>|<|!=)?\s*([A-Za-z0-9_.\-+]+)?")


@dataclass(frozen=True)
class DependencySpec:
    name: str
    version: str | None
    ecosystem: str
    manifest_path: str
    pinned: bool


def parse_dependencies(manifest: ArtifactManifest) -> list[DependencySpec]:
    """Extract dependency declarations from manifests without installing anything."""
    root = Path(manifest.quarantine_path)
    deps: list[DependencySpec] = []

    for entry in manifest.files:
        path = root / Path(*entry.relative_path.split("/"))
        name_lower = path.name.lower()

        if name_lower == "requirements.txt" and path.exists():
            for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw_line.split("#", 1)[0].strip()
                if not line or line.startswith("-"):
                    continue
                m = _REQ_PIN_RE.match(line)
                if m:
                    pkg, op, ver = m.group(1), m.group(2), m.group(3)
                    pinned = op == "==" and bool(ver)
                    deps.append(
                        DependencySpec(
                            name=pkg,
                            version=ver if pinned else None,
                            ecosystem="PyPI",
                            manifest_path=entry.relative_path,
                            pinned=pinned,
                        )
                    )

        elif name_lower == "package.json" and path.exists():
            try:
                data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
            except json.JSONDecodeError:
                continue
            if not isinstance(data, dict):
                continue
            for section in ("dependencies", "devDependencies", "optionalDependencies"):
                block = data.get(section)
                if not isinstance(block, dict):
                    continue
                for pkg, spec in block.items():
                    spec_str = str(spec).strip()
                    pinned = bool(re.match(r"^\d+\.\d+\.\d+(-[A-Za-z0-9.\-]+)?$", spec_str))
                    deps.append(
                        DependencySpec(
                            name=pkg,
                            version=spec_str if pinned else None,
                            ecosystem="npm",
                            manifest_path=entry.relative_path,
                            pinned=pinned,
                        )
                    )

    return deps


def _load_offline_osv_db(db_path: Path) -> tuple[dict[tuple[str, str, str], list[str]], str]:
    """Load an optional offline OSV JSON snapshot mapping packages to vuln IDs."""
    raw = json.loads(db_path.read_text(encoding="utf-8"))
    age_days = (datetime.now(UTC) - datetime.fromtimestamp(db_path.stat().st_mtime, tz=UTC)).days
    index: dict[tuple[str, str, str], list[str]] = {}
    entries = raw if isinstance(raw, list) else raw.get("vulnerabilities", [])
    for item in entries:
        if not isinstance(item, dict):
            continue
        vid = str(item.get("id", "OSV-UNKNOWN"))
        for aff in item.get("affected", []):
            pkg = aff.get("package") if isinstance(aff, dict) else None
            if not isinstance(pkg, dict):
                continue
            eco = str(pkg.get("ecosystem", ""))
            pname = str(pkg.get("name", "")).lower()
            for ver in aff.get("versions", []):
                key = (eco, pname, str(ver))
                index.setdefault(key, []).append(vid)
    return index, f"offline ({age_days}d old)"


def analyze_dependencies(
    manifest: ArtifactManifest,
    privacy: PrivacyController,
    *,
    offline_db_path: str | None = None,
    timeout: int = 20,
) -> EngineResult:
    """Audit manifests for unpinned deps and known vulnerabilities (OSV.dev or offline)."""
    deps = parse_dependencies(manifest)
    findings: list[NormalizedFinding] = []
    warnings: list[str] = []
    db_source = "none"

    for dep in deps:
        if not dep.pinned:
            findings.append(
                NormalizedFinding(
                    finding_id=f"dep-{uuid.uuid4().hex[:10]}",
                    scanner_name="skillguard-dependency-intel",
                    scanner_version="0.1.0",
                    original_rule_id="SG-DEP-UNPINNED",
                    category="unpinned_dependency",
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    file_path=dep.manifest_path,
                    evidence=f"Unpinned {dep.ecosystem} dependency: {dep.name}",
                    recommendation="Pin dependency versions strictly (e.g., ==x.y.z) and ship a lockfile.",
                    remediation="Update manifest to use exact version pins and hashes.",
                )
            )

    pinned_deps = [d for d in deps if d.pinned and d.version]
    if not pinned_deps:
        return EngineResult(
            engine_name="skillguard-dependency-intel",
            engine_version="0.1.0",
            status=EngineStatus.COMPLETED,
            completed=True,
            coverage_ratio=1.0,
            findings=findings,
            metadata={"dependency_count": len(deps), "pinned_count": 0, "osv_source": "not_needed"},
        )

    # Check offline DB first when supplied
    if offline_db_path and Path(offline_db_path).exists():
        index, db_source = _load_offline_osv_db(Path(offline_db_path))
        for dep in pinned_deps:
            vids = index.get((dep.ecosystem, dep.name.lower(), dep.version or ""), [])
            for vid in vids:
                findings.append(
                    NormalizedFinding(
                        finding_id=f"osv-{uuid.uuid4().hex[:10]}",
                        scanner_name="skillguard-dependency-intel",
                        scanner_version="0.1.0",
                        original_rule_id=vid,
                        category="vulnerable_dependency",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        file_path=dep.manifest_path,
                        evidence=f"Offline OSV match: {dep.ecosystem}/{dep.name}@{dep.version} -> {vid}",
                        recommendation="Upgrade or replace the vulnerable dependency.",
                        remediation=f"Consult advisory {vid} and upgrade {dep.name}.",
                        is_blocking=True,
                    )
                )
        return EngineResult(
            engine_name="skillguard-dependency-intel",
            engine_version="0.1.0",
            status=EngineStatus.COMPLETED,
            completed=True,
            coverage_ratio=1.0,
            findings=findings,
            metadata={
                "dependency_count": len(deps),
                "pinned_count": len(pinned_deps),
                "osv_source": db_source,
            },
        )

    # Otherwise check privacy permission for live OSV.dev querybatch (metadata only)
    allowed = privacy.check_egress(
        destination=OSV_QUERYBATCH_URL,
        data_class="package_metadata",
        purpose="Query OSV.dev for known vulnerabilities in pinned dependencies",
        contains_skill_content=False,
    )
    if not allowed:
        warnings.append(
            "OSV.dev live lookup blocked by privacy mode and no offline OSV database configured."
        )
        return EngineResult(
            engine_name="skillguard-dependency-intel",
            engine_version="0.1.0",
            status=EngineStatus.INCOMPLETE,
            completed=False,
            coverage_ratio=0.5,
            findings=findings,
            warnings=warnings,
            metadata={
                "dependency_count": len(deps),
                "pinned_count": len(pinned_deps),
                "osv_source": "unavailable",
            },
        )

    payload = {
        "queries": [
            {"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version}
            for d in pinned_deps
        ]
    }
    req = urllib.request.Request(
        OSV_QUERYBATCH_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "SkillGuard/0.1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            data = json.loads(resp.read().decode("utf-8"))
        db_source = "osv.dev-live"
    except Exception as exc:
        warnings.append(f"OSV.dev lookup failed: {exc}")
        return EngineResult(
            engine_name="skillguard-dependency-intel",
            engine_version="0.1.0",
            status=EngineStatus.INCOMPLETE,
            completed=False,
            coverage_ratio=0.5,
            findings=findings,
            warnings=warnings,
            metadata={
                "dependency_count": len(deps),
                "pinned_count": len(pinned_deps),
                "osv_source": "error",
            },
        )

    results = data.get("results", []) if isinstance(data, dict) else []
    for dep, res in zip(pinned_deps, results, strict=False):
        vulns = res.get("vulns", []) if isinstance(res, dict) else []
        for v in vulns:
            vid = str(v.get("id", "OSV-UNKNOWN"))
            findings.append(
                NormalizedFinding(
                    finding_id=f"osv-{uuid.uuid4().hex[:10]}",
                    scanner_name="skillguard-dependency-intel",
                    scanner_version="0.1.0",
                    original_rule_id=vid,
                    category="vulnerable_dependency",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    file_path=dep.manifest_path,
                    evidence=f"OSV.dev match: {dep.ecosystem}/{dep.name}@{dep.version} -> {vid}",
                    recommendation="Upgrade or replace the vulnerable dependency.",
                    remediation=f"Consult https://osv.dev/vulnerability/{vid} and upgrade {dep.name}.",
                    is_blocking=True,
                )
            )

    return EngineResult(
        engine_name="skillguard-dependency-intel",
        engine_version="0.1.0",
        status=EngineStatus.COMPLETED,
        completed=True,
        coverage_ratio=1.0,
        findings=findings,
        metadata={
            "dependency_count": len(deps),
            "pinned_count": len(pinned_deps),
            "osv_source": db_source,
        },
    )
