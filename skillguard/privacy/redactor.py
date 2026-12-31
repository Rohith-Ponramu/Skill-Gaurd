"""Secret redaction for logs, evidence snippets, and reports."""

from __future__ import annotations

import re

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OPENAI_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("ANTHROPIC_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GITHUB_PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b")),
    (
        "PRIVATE_KEY_BLOCK",
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    ),
    (
        "BEARER_TOKEN",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{16,}"),
    ),
    (
        "GENERIC_SECRET_ASSIGN",
        re.compile(
            r"""(?i)\b(api[_-]?key|secret|token|password|passwd|access[_-]?key)\b(\s*[:=]\s*['"]?)([^'"\s]{8,})"""
        ),
    ),
]


def redact_secrets(text: str) -> str:
    """Mask known credential and token formats in ``text``."""
    if not text:
        return text
    result = text
    for label, pattern in _SECRET_PATTERNS:
        if label == "GENERIC_SECRET_ASSIGN":
            result = pattern.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", result)
        elif label == "BEARER_TOKEN":
            result = pattern.sub("Bearer [REDACTED]", result)
        else:
            result = pattern.sub(f"[REDACTED:{label}]", result)
    return result
