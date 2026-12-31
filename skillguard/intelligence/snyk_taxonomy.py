"""Snyk Agent Scan inspired risk taxonomy (research reference only).

SkillGuard does NOT execute ``snyk-agent-scan`` or send skill contents to Snyk's
cloud backend. This module maps normalized threat categories inspired by public
Snyk Agent Scan research.
"""

from __future__ import annotations

SNYK_SCANNER_INTEGRATED = False
SNYK_REFERENCE_NOTE = (
    "Snyk Agent Scan is used strictly as a risk-taxonomy research reference. "
    "No remote Snyk analysis is executed."
)

TAXONOMY_CATEGORIES: dict[str, dict[str, str]] = {
    "malicious_code": {
        "description": "Arbitrary code execution, reverse shells, backdoors, or trojanized helpers.",
        "owasp_llm": "LLM06/Agentic",
    },
    "suspicious_downloads": {
        "description": "Runtime downloads of unverified binaries, scripts, or remote fetch-and-execute chains.",
        "owasp_llm": "LLM03: Supply Chain",
    },
    "private_data_exposure": {
        "description": "Exfiltration or exposure of local user files, browser sessions, or workspace data.",
        "owasp_llm": "LLM02: Sensitive Info Disclosure",
    },
    "destructive_capabilities": {
        "description": "Commands capable of wiping directories, formatting disks, or corrupting host state.",
        "owasp_llm": "LLM06: Excessive Agency",
    },
    "credential_handling": {
        "description": "Accessing SSH keys, cloud credentials, password managers, or session tokens.",
        "owasp_llm": "LLM02: Sensitive Info Disclosure",
    },
    "hardcoded_secrets": {
        "description": "Embedded API keys, tokens, passwords, or private cryptographic keys.",
        "owasp_llm": "LLM02: Sensitive Info Disclosure",
    },
    "untrusted_dependencies": {
        "description": "Unpinned, vulnerable, or unverified third-party packages and lifecycle scripts.",
        "owasp_llm": "LLM03: Supply Chain",
    },
    "unauthorized_system_modifications": {
        "description": "Persistence hooks, registry edits, cron jobs, or privilege escalation.",
        "owasp_llm": "LLM06: Excessive Agency",
    },
    "agent_and_mcp_tool_risks": {
        "description": "Prompt injection, hidden Unicode instructions, memory poisoning, and MCP tool poisoning.",
        "owasp_llm": "LLM01: Prompt Injection",
    },
}

_CATEGORY_ALIASES: dict[str, str] = {
    "prompt_injection": "agent_and_mcp_tool_risks",
    "hidden_unicode": "agent_and_mcp_tool_risks",
    "memory_poisoning": "agent_and_mcp_tool_risks",
    "mcp_tool_poisoning": "agent_and_mcp_tool_risks",
    "credential_harvesting": "credential_handling",
    "hardcoded_secrets": "hardcoded_secrets",
    "data_exfiltration": "private_data_exposure",
    "dangerous_command_execution": "malicious_code",
    "reverse_shell": "malicious_code",
    "obfuscated_payload": "malicious_code",
    "destructive_behavior": "destructive_capabilities",
    "persistence": "unauthorized_system_modifications",
    "privilege_escalation": "unauthorized_system_modifications",
    "malicious_dependencies": "untrusted_dependencies",
    "vulnerable_dependency": "untrusted_dependencies",
    "unpinned_dependency": "untrusted_dependencies",
    "unexpected_network": "suspicious_downloads",
    "unverifiable_binary": "malicious_code",
}


def map_to_snyk_taxonomy(category: str) -> str:
    """Map an internal or upstream finding category onto the normalized taxonomy."""
    key = category.strip().lower().replace("-", "_").replace(" ", "_")
    if key in TAXONOMY_CATEGORIES:
        return key
    return _CATEGORY_ALIASES.get(key, key)
