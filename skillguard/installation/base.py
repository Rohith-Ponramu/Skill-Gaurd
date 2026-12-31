"""Abstract agent installation adapter interface."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path


class AgentInstallAdapter(ABC):
    """Contract for installing verified skills into an AI coding agent."""

    agent_name: str

    @abstractmethod
    def target_dir(self, skill_name: str, *, scope: str, project_root: Path | None = None) -> Path:
        """Return the official installation directory for ``skill_name``."""
