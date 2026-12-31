"""Safe subprocess execution helpers (no shell interpolation, sanitized env)."""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

_ALLOWED_ENV_KEYS = (
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
    "LANG",
    "LC_ALL",
    "PYTHONUTF8",
    "PYTHONIOENCODING",
)


@dataclass(frozen=True)
class SubprocessResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    command: tuple[str, ...] = ()


def sanitized_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Build a minimal environment excluding API keys, tokens, and secrets."""
    env = {k: os.environ[k] for k in _ALLOWED_ENV_KEYS if k in os.environ}
    env.setdefault("PYTHONUTF8", "1")
    env.setdefault("GIT_TERMINAL_PROMPT", "0")
    if extra:
        env.update(extra)
    return env


def resolve_executable(name: str) -> str | None:
    """Locate an executable on PATH without shell lookup."""
    return shutil.which(name)


def run_safe(
    args: list[str],
    *,
    cwd: Path | None = None,
    timeout: int = 120,
    extra_env: dict[str, str] | None = None,
) -> SubprocessResult:
    """Execute a subprocess with ``shell=False``, sanitized env, and timeout."""
    if not args:
        raise ValueError("Subprocess command must not be empty.")
    try:
        completed = subprocess.run(
            args,
            cwd=str(cwd) if cwd else None,
            env=sanitized_env(extra_env),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            shell=False,
            check=False,
        )
        return SubprocessResult(
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
            timed_out=False,
            command=tuple(args),
        )
    except subprocess.TimeoutExpired as exc:
        return SubprocessResult(
            returncode=-1,
            stdout=(exc.stdout or "") if isinstance(exc.stdout, str) else "",
            stderr=(exc.stderr or "")
            if isinstance(exc.stderr, str)
            else f"Timed out after {timeout}s",
            timed_out=True,
            command=tuple(args),
        )
