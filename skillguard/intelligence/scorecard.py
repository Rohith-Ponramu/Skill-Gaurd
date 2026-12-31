"""OpenSSF Scorecard lookup (metadata-only, gated by PrivacyController)."""

from __future__ import annotations

import json
import urllib.request
from urllib.parse import urlparse

from skillguard.privacy.controller import PrivacyController

SCORECARD_API_BASE = "https://api.securityscorecards.dev/projects"


def extract_repo_slug(source_url: str | None) -> tuple[str, str, str] | None:
    """Return ``(platform, owner, repo)`` for supported GitHub/GitLab URLs."""
    if not source_url:
        return None
    parsed = urlparse(source_url)
    host = (parsed.hostname or "").lower()
    if host not in ("github.com", "gitlab.com"):
        return None
    parts = [p for p in parsed.path.strip("/").split("/") if p]
    if len(parts) < 2:
        return None
    repo = parts[1].removesuffix(".git")
    return host, parts[0], repo


def fetch_scorecard(
    source_url: str | None,
    privacy: PrivacyController,
    *,
    timeout: int = 15,
) -> tuple[float | None, str]:
    """Fetch OpenSSF Scorecard score when permitted by privacy mode."""
    slug = extract_repo_slug(source_url)
    if not slug:
        return None, "Not a GitHub/GitLab repository URL."
    platform, owner, repo = slug
    endpoint = f"{SCORECARD_API_BASE}/{platform}/{owner}/{repo}"
    if not privacy.check_egress(
        destination=endpoint,
        data_class="repo_metadata",
        purpose="Query OpenSSF Scorecard repository security posture",
        contains_skill_content=False,
    ):
        return None, "Blocked by privacy mode."

    req = urllib.request.Request(endpoint, headers={"User-Agent": "SkillGuard/0.1.0"})  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            data = json.loads(resp.read().decode("utf-8"))
        score = data.get("score")
        if isinstance(score, (int, float)):
            return float(score), "Retrieved from OpenSSF Scorecard API."
        return None, "Scorecard response missing numeric score."
    except Exception as exc:
        return None, f"Scorecard lookup unavailable: {exc}"
