"""Cross-platform path validation with first-class Windows safety."""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath, PureWindowsPath

WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

_SAFE_SKILL_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")


class UnsafePathError(ValueError):
    """Raised when a path attempts traversal or violates platform safety."""


def validate_relative_member_path(raw_name: str) -> PurePosixPath:
    """Validate an archive or skill member path against traversal and Windows hazards."""
    if not raw_name or "\x00" in raw_name:
        raise UnsafePathError(f"Empty or NUL-containing path rejected: {raw_name!r}")

    normalized = raw_name.replace("\\", "/")
    if normalized.startswith("/") or normalized.startswith("~"):
        raise UnsafePathError(f"Absolute or home-relative path rejected: {raw_name!r}")

    win_path = PureWindowsPath(raw_name)
    if win_path.drive or win_path.root:
        raise UnsafePathError(f"Windows drive/root path rejected: {raw_name!r}")

    parts = [p for p in normalized.split("/") if p not in ("", ".")]
    if not parts:
        raise UnsafePathError(f"Degenerate archive member path rejected: {raw_name!r}")

    for part in parts:
        if part == "..":
            raise UnsafePathError(f"Parent traversal rejected: {raw_name!r}")
        if ":" in part:
            raise UnsafePathError(f"Alternate data stream or colon rejected: {raw_name!r}")
        if part.endswith((" ", ".")):
            raise UnsafePathError(f"Trailing dot/space unsafe on Windows: {raw_name!r}")
        stem = part.split(".", 1)[0].upper()
        if stem in WINDOWS_RESERVED_NAMES:
            raise UnsafePathError(f"Windows reserved filename rejected: {raw_name!r}")

    return PurePosixPath(*parts)


def resolve_within_root(root: Path, relative_path: str | PurePosixPath) -> Path:
    """Resolve ``relative_path`` under ``root`` and ensure it cannot escape."""
    rel = validate_relative_member_path(str(relative_path))
    root_resolved = root.resolve()
    candidate = (root_resolved / Path(*rel.parts)).resolve()
    try:
        candidate.relative_to(root_resolved)
    except ValueError as exc:
        raise UnsafePathError(f"Path escapes root directory: {relative_path!r}") from exc
    return candidate


def sanitize_skill_name(raw_name: str) -> str:
    """Validate and return a safe skill directory identifier."""
    name = raw_name.strip()
    if not _SAFE_SKILL_NAME_RE.match(name):
        cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "-", name).strip("._-")
        name = cleaned[:64] or "unnamed-skill"
    stem = name.split(".", 1)[0].upper()
    if stem in WINDOWS_RESERVED_NAMES:
        name = f"skill-{name}"
    return name
