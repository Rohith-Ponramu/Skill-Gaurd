"""OpenAI Codex skill installation adapter.

Official paths per agentskills.io & OpenAI Codex docs:
- Project scope: ``<project_root>/.agents/skills/<skill-name>/``
- User scope:    ``~/.agents/skills/<skill-name>/``
"""

from __future__ import annotations

from pathlib import Path

from skillguard.installation.base import AgentInstallAdapter
from skillguard.utils.paths import sanitize_skill_name


class CodexInstallAdapter(AgentInstallAdapter):
    agent_name = "codex"

    def target_dir(self, skill_name: str, *, scope: str, project_root: Path | None = None) -> Path:
        safe_name = sanitize_skill_name(skill_name)
        scope_norm = scope.strip().lower()
        if scope_norm == "user":
            return (Path.home() / ".agents" / "skills" / safe_name).resolve()
        if scope_norm == "project":
            base = (project_root or Path.cwd()).resolve()
            return (base / ".agents" / "skills" / safe_name).resolve()
        raise ValueError(
            f"Unsupported installation scope: {scope!r} (expected 'project' or 'user')."
        )
