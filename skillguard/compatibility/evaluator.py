"""Use-case compatibility evaluator.

Evaluates whether a skill's capabilities are proportionate to the user's
stated intended functionality, target agent, and installation scope.
Does NOT confuse compatibility with security.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

from skillguard.models import (
    ArtifactManifest,
    CompatibilityReport,
    CompatibilityStatus,
    NormalizedFinding,
)

_NETWORK_KEYWORDS = frozenset(
    {
        "api",
        "http",
        "web",
        "fetch",
        "download",
        "cloud",
        "sync",
        "github",
        "remote",
        "network",
        "webhook",
    }
)
_SUPPORTED_AGENTS = frozenset({"codex", "opencode", "claude-code", "cursor"})


def _read_advertised_description(manifest: ArtifactManifest) -> str | None:
    skill_md = Path(manifest.quarantine_path) / "SKILL.md"
    if not skill_md.exists():
        return None
    text = skill_md.read_text(encoding="utf-8", errors="replace")
    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) >= 3:
            try:
                front = yaml.safe_load(parts[1]) or {}
                if isinstance(front, dict) and front.get("description"):
                    return str(front["description"]).strip()
            except yaml.YAMLError:
                pass
    return None


def _tokenize(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-zA-Z0-9]+", text.lower()) if len(w) > 2}


def evaluate_compatibility(
    manifest: ArtifactManifest,
    findings: list[NormalizedFinding],
    *,
    intended_use_case: str,
    target_agent: str,
    installation_scope: str,
    external_urls: list[str] | None = None,
) -> CompatibilityReport:
    """Return MATCH / OVERPRIVILEGED / MISMATCH / UNKNOWN for the intended use."""
    use_case_clean = intended_use_case.strip()
    agent_norm = target_agent.strip().lower()
    advertised = _read_advertised_description(manifest)
    urls = external_urls or []

    capabilities: list[str] = []
    cred_signals: list[str] = []
    hooks_or_agents: list[str] = []
    deps_found: list[str] = []
    reasons: list[str] = []

    for f in manifest.files:
        if f.file_type == "dependency_manifest":
            deps_found.append(f.relative_path)
        lower_rel = f.relative_path.lower()
        if "mcp" in lower_rel or "hook" in lower_rel or "agents/" in lower_rel:
            hooks_or_agents.append(f.relative_path)

    for finding in findings:
        cat = finding.category
        if cat not in capabilities:
            capabilities.append(cat)
        if cat in ("credential_harvesting", "hardcoded_secrets"):
            cred_signals.append(f"{finding.original_rule_id}: {finding.file_path}")
        if cat == "mcp_tool_poisoning" and finding.file_path:
            if finding.file_path not in hooks_or_agents:
                hooks_or_agents.append(finding.file_path)

    requires_net = bool(
        urls or any(f.category in ("unexpected_network", "data_exfiltration") for f in findings)
    )

    if not use_case_clean:
        return CompatibilityReport(
            intended_use_case=intended_use_case,
            target_agent=agent_norm,
            installation_scope=installation_scope,
            status=CompatibilityStatus.UNKNOWN,
            advertised_purpose=advertised,
            detected_capabilities=capabilities,
            requires_external_network=requires_net,
            external_urls=urls[:25],
            dependencies_found=deps_found,
            credential_access_signals=cred_signals,
            hooks_or_agents_found=hooks_or_agents,
            reasons=["No intended use case was provided."],
        )

    if agent_norm not in _SUPPORTED_AGENTS:
        reasons.append(f"Target agent {target_agent!r} has no built-in compatibility profile.")

    use_tokens = _tokenize(use_case_clean)
    expects_network = bool(use_tokens & _NETWORK_KEYWORDS)

    status = CompatibilityStatus.MATCH

    if cred_signals:
        status = CompatibilityStatus.OVERPRIVILEGED
        reasons.append("Skill accesses or embeds credentials unrelated to typical use.")

    if hooks_or_agents:
        if status == CompatibilityStatus.MATCH:
            status = CompatibilityStatus.OVERPRIVILEGED
        reasons.append(f"Skill includes hooks, agents, or MCP configs: {hooks_or_agents}")

    if requires_net and not expects_network:
        if status == CompatibilityStatus.MATCH:
            status = CompatibilityStatus.OVERPRIVILEGED
        reasons.append("Skill exhibits external network activity not implied by intended use case.")

    if advertised:
        adv_tokens = _tokenize(advertised)
        overlap = use_tokens & adv_tokens
        if use_tokens and adv_tokens and not overlap and status == CompatibilityStatus.MATCH:
            status = CompatibilityStatus.MISMATCH
            reasons.append(
                f"Advertised purpose ({advertised!r}) does not clearly overlap with intended use case ({use_case_clean!r})."
            )
    else:
        if status == CompatibilityStatus.MATCH:
            status = CompatibilityStatus.UNKNOWN
            reasons.append("No SKILL.md description found to verify advertised purpose.")

    if not reasons:
        reasons.append(
            "Declared purpose and detected capabilities appear proportionate to the use case."
        )

    return CompatibilityReport(
        intended_use_case=use_case_clean,
        target_agent=agent_norm,
        installation_scope=installation_scope,
        status=status,
        advertised_purpose=advertised,
        detected_capabilities=capabilities,
        requires_external_network=requires_net,
        external_urls=urls[:25],
        dependencies_found=deps_found,
        credential_access_signals=cred_signals,
        hooks_or_agents_found=hooks_or_agents,
        reasons=reasons,
    )
