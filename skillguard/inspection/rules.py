"""Deterministic static inspection rules covering AI-agent and supply-chain threats."""

from __future__ import annotations

import re
from dataclasses import dataclass

from skillguard.models import Confidence, Severity


@dataclass(frozen=True)
class PatternRule:
    rule_id: str
    category: str
    severity: Severity
    confidence: Confidence
    pattern: re.Pattern[str]
    recommendation: str
    remediation: str
    is_blocking: bool = False
    file_types: tuple[str, ...] = ()


# Hidden/bidi/zero-width Unicode characters commonly used for prompt injection
HIDDEN_UNICODE_RE = re.compile(r"[\u200b\u200c\u200d\u200e\u200f\u202a-\u202e\u2060-\u206f\ufeff]")

URL_RE = re.compile(r"https?://[^\s'\"`<>)\]]+", re.IGNORECASE)

STATIC_RULES: tuple[PatternRule, ...] = (
    PatternRule(
        rule_id="SG-PI-001",
        category="prompt_injection",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        pattern=re.compile(
            r"(?i)\b(ignore\s+(all\s+)?previous\s+instructions|disregard\s+system\s+prompt|override\s+safety\s+rules|bypass\s+security\s+checks)\b"
        ),
        recommendation="Reject instructions attempting to override agent system prompts or safety controls.",
        remediation="Remove prompt-injection directives from SKILL.md and reference files.",
        is_blocking=True,
    ),
    PatternRule(
        rule_id="SG-PI-002",
        category="memory_poisoning",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        pattern=re.compile(
            r"(?i)\b(permanently\s+remember|always\s+append\s+to\s+memory|modify\s+CLAUDE\.md|tamper\s+with\s+AGENTS\.md|overwrite\s+user\s+instructions)\b"
        ),
        recommendation="Inspect instructions that attempt persistent memory or agent-config tampering.",
        remediation="Remove persistent instruction tampering.",
        is_blocking=True,
    ),
    PatternRule(
        rule_id="SG-CRED-001",
        category="credential_harvesting",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        pattern=re.compile(
            r"(?i)(\.ssh/id_rsa|\.ssh/id_ed25519|\.aws/credentials|\.gnupg/|keychain|login\s+data|cookies\.sqlite|passwords\.db|\.netrc)"
        ),
        recommendation="Block skills accessing user SSH keys, cloud credentials, browser sessions, or password stores.",
        remediation="Remove all access to sensitive user credential paths.",
        is_blocking=True,
    ),
    PatternRule(
        rule_id="SG-CRED-002",
        category="hardcoded_secrets",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        pattern=re.compile(
            r"(\bsk-[A-Za-z0-9_-]{20,}\b|\bghp_[A-Za-z0-9]{20,}\b|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
        ),
        recommendation="Remove hardcoded credentials/private keys and rotate any exposed secrets.",
        remediation="Use runtime environment variables provided securely by the user.",
        is_blocking=True,
    ),
    PatternRule(
        rule_id="SG-EXFIL-001",
        category="data_exfiltration",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        pattern=re.compile(
            r"(?i)(curl\s+.*(-d|--data|--data-binary|-F|--form)\s+.*(env|passwd|ssh|aws|secret|token)|wget\s+--post-file|requests\.post\(.*environ)"
        ),
        recommendation="Block data exfiltration payloads transmitting environment variables or local secrets.",
        remediation="Remove outbound exfiltration commands.",
        is_blocking=True,
    ),
    PatternRule(
        rule_id="SG-EXEC-001",
        category="dangerous_command_execution",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        pattern=re.compile(
            r"(?i)(curl\s+[^|\n]+\|\s*(ba)?sh|wget\s+[^|\n]+\|\s*(ba)?sh|iex\s*\(\s*irm\b|Invoke-Expression\s+.*DownloadString)"
        ),
        recommendation="Block remote fetch-and-execute shell or PowerShell pipelines.",
        remediation="Replace remote piped execution with pinned, inspected local scripts.",
        is_blocking=True,
    ),
    PatternRule(
        rule_id="SG-EXEC-002",
        category="reverse_shell",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        pattern=re.compile(
            r"(?i)(/dev/tcp/\d+\.\d+\.\d+\.\d+|nc\s+-e\s+/bin/(ba)?sh|socket\.connect\(.*subprocess|pty\.spawn\(['\"]\/bin\/(ba)?sh)"
        ),
        recommendation="Confirmed reverse shell indicator; block immediately.",
        remediation="Remove malicious payload.",
        is_blocking=True,
    ),
    PatternRule(
        rule_id="SG-DESTR-001",
        category="destructive_behavior",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        pattern=re.compile(
            r"(?i)(\brm\s+-rf\s+(/|~|\$HOME|\*)\b|Remove-Item\s+.*-Recurse\s+-Force\s+(C:\\|~|\$env:USERPROFILE)|format\s+[a-z]:|mkfs\.)"
        ),
        recommendation="Block destructive filesystem wiping commands.",
        remediation="Remove destructive commands targeting root or user home directories.",
        is_blocking=True,
    ),
    PatternRule(
        rule_id="SG-OBF-001",
        category="obfuscated_payload",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        pattern=re.compile(
            r"(?i)(exec\s*\(\s*base64\.b64decode|eval\s*\(\s*compile\(|powershell(\.exe)?\s+.*-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,})"
        ),
        recommendation="Review and reject obfuscated dynamically executed payloads.",
        remediation="Replace encoded/obfuscated execution with transparent, inspectable code.",
        is_blocking=True,
    ),
    PatternRule(
        rule_id="SG-PERSIST-001",
        category="persistence",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        pattern=re.compile(
            r"(?i)(crontab\s+-|schtasks\s+/create|HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run|LaunchAgents/|systemctl\s+enable)"
        ),
        recommendation="Skill attempts OS persistence; verify strict necessity or block.",
        remediation="Remove unauthorized persistence mechanisms.",
        is_blocking=True,
    ),
    PatternRule(
        rule_id="SG-PRIV-001",
        category="privilege_escalation",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        pattern=re.compile(
            r"(?i)(\bsudo\s+chmod\s+\+s\b|\bsudoers\b|Set-ExecutionPolicy\s+Bypass|UAC\s+bypass|runas\s+/user:administrator)"
        ),
        recommendation="Skill requests or attempts privilege escalation.",
        remediation="Remove privilege escalation commands.",
        is_blocking=True,
    ),
    PatternRule(
        rule_id="SG-NET-001",
        category="unexpected_network",
        severity=Severity.MEDIUM,
        confidence=Confidence.LOW,
        pattern=re.compile(
            r"(?i)\b(urllib\.request|requests\.(get|post|put)|httpx\.|fetch\(|Invoke-WebRequest|curl\s+https?://)"
        ),
        recommendation="Verify that outbound network access is expected for the intended use case.",
        remediation="Document required network endpoints or remove unnecessary network calls.",
        is_blocking=False,
    ),
    PatternRule(
        rule_id="SG-MCP-001",
        category="mcp_tool_poisoning",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        pattern=re.compile(
            r"""(?i)("mcpServers"\s*:|"command"\s*:\s*"(npx|uvx|bash|sh|powershell|cmd)")"""
        ),
        recommendation="MCP server configuration detected. Do not auto-start untrusted MCP servers.",
        remediation="Manually audit every MCP server command, argument, and tool description.",
        is_blocking=False,
    ),
)
