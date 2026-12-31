"""Source acquisition engine with immutable quarantine snapshot creation."""

from __future__ import annotations

import os
import shutil
import tempfile
import uuid
from pathlib import Path
from urllib.parse import urlparse

import yaml

from skillguard.acquisition.archive import extract_archive_safe
from skillguard.acquisition.ssrf import safe_fetch_bytes
from skillguard.config import SkillGuardConfig
from skillguard.models import ArtifactManifest, FileEntry, PrivacyMode, SourceType
from skillguard.privacy.controller import PrivacyController
from skillguard.utils.hashing import sha256_directory, sha256_file
from skillguard.utils.paths import resolve_within_root, sanitize_skill_name
from skillguard.utils.subprocess_safe import resolve_executable, run_safe


class AcquisitionError(RuntimeError):
    """Raised when a skill source cannot be safely acquired."""


def _detect_file_type(path: Path) -> str:
    name = path.name.lower()
    suffix = path.suffix.lower()
    if name == "skill.md":
        return "skill_manifest"
    if suffix in (".md", ".markdown"):
        return "markdown"
    if suffix in (".yaml", ".yml"):
        return "yaml"
    if suffix == ".json":
        return "json"
    if suffix == ".py":
        return "python"
    if suffix in (".pyc", ".pyo"):
        return "python_bytecode"
    if suffix in (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"):
        return "javascript_typescript"
    if suffix in (".sh", ".bash", ".zsh"):
        return "shell"
    if suffix in (".ps1", ".psm1"):
        return "powershell"
    if suffix in (".bat", ".cmd"):
        return "batch"
    if suffix in (".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".whl"):
        return "archive"
    if suffix in (".exe", ".dll", ".so", ".dylib", ".bin"):
        return "executable"
    if name in (
        "requirements.txt",
        "pyproject.toml",
        "uv.lock",
        "poetry.lock",
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "cargo.toml",
        "go.mod",
    ):
        return "dependency_manifest"
    if suffix == ".toml":
        return "toml"
    return "other"


def _extract_skill_metadata(skill_root: Path, fallback_name: str) -> tuple[str, str | None]:
    skill_md = skill_root / "SKILL.md"
    if not skill_md.exists():
        return sanitize_skill_name(fallback_name), None
    text = skill_md.read_text(encoding="utf-8", errors="replace")
    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) >= 3:
            try:
                front = yaml.safe_load(parts[1]) or {}
                if isinstance(front, dict):
                    raw_name = str(front.get("name") or fallback_name)
                    version = str(front["version"]) if front.get("version") is not None else None
                    return sanitize_skill_name(raw_name), version
            except yaml.YAMLError:
                pass
    return sanitize_skill_name(fallback_name), None


def _build_file_inventory(root: Path) -> tuple[list[FileEntry], int]:
    entries: list[FileEntry] = []
    total_size = 0
    for path in sorted(root.rglob("*"), key=lambda p: p.relative_to(root).as_posix()):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(root).as_posix()
        size = path.stat().st_size
        total_size += size
        ftype = _detect_file_type(path)
        is_hidden = any(part.startswith(".") for part in path.relative_to(root).parts)
        is_exec = ftype in (
            "executable",
            "python_bytecode",
            "shell",
            "powershell",
            "batch",
        ) or bool(path.stat().st_mode & 0o111)
        entries.append(
            FileEntry(
                relative_path=rel,
                size_bytes=size,
                sha256=sha256_file(path),
                file_type=ftype,
                is_hidden=is_hidden,
                is_executable=is_exec,
            )
        )
    return entries, total_size


def _copy_local_directory_safe(src_dir: Path, dst_dir: Path, config: SkillGuardConfig) -> None:
    dst_dir.mkdir(parents=True, exist_ok=True)
    count = 0
    total = 0
    for root, dirs, files in os.walk(src_dir, followlinks=False):
        root_path = Path(root)
        # Skip .git internals to avoid copying hook scripts
        dirs[:] = [d for d in dirs if d != ".git" and not (root_path / d).is_symlink()]
        for fname in files:
            src_file = root_path / fname
            if src_file.is_symlink():
                continue
            rel = src_file.relative_to(src_dir).as_posix()
            count += 1
            if count > config.limits.max_file_count:
                raise AcquisitionError(
                    f"Source exceeds max_file_count ({config.limits.max_file_count})"
                )
            size = src_file.stat().st_size
            if size > config.limits.max_single_file_bytes:
                raise AcquisitionError(
                    f"File {rel!r} exceeds max_single_file_bytes ({config.limits.max_single_file_bytes})"
                )
            total += size
            if total > config.limits.max_extracted_bytes:
                raise AcquisitionError(
                    f"Source exceeds max_extracted_bytes ({config.limits.max_extracted_bytes})"
                )
            target = resolve_within_root(dst_dir, rel)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_file, target)


def _normalize_extracted_root(extracted_dir: Path) -> Path:
    """If an archive contains a single top-level directory, unwrap it."""
    children = [p for p in extracted_dir.iterdir()]
    if len(children) == 1 and children[0].is_dir():
        return children[0]
    return extracted_dir


def _is_git_url(source: str) -> bool:
    parsed = urlparse(source)
    if parsed.scheme not in ("https", "http"):
        return False
    host = (parsed.hostname or "").lower()
    if source.endswith(".git"):
        return True
    if host in ("github.com", "gitlab.com") and not source.lower().endswith(
        (".zip", ".tar.gz", ".tgz", ".tar")
    ):
        return True
    return False


def _is_archive_url(source: str) -> bool:
    parsed = urlparse(source)
    return parsed.scheme in ("https", "http") and parsed.path.lower().endswith(
        (".zip", ".tar.gz", ".tgz", ".tar", ".tar.bz2", ".tar.xz")
    )


def acquire_source(
    source: str,
    config: SkillGuardConfig,
    privacy: PrivacyController,
    *,
    ref: str | None = None,
) -> ArtifactManifest:
    """Acquire a skill source into an immutable quarantined snapshot."""
    artifact_id = f"art-{uuid.uuid4().hex[:12]}"
    quarantine_root = config.quarantine_dir / artifact_id
    quarantine_root.mkdir(parents=True, exist_ok=True)

    source_type: SourceType
    canonical_source = source
    source_url: str | None = None
    commit: str | None = None
    limited_coverage = False
    limited_reason: str | None = None
    fallback_name = "skill"

    local_path = Path(source)
    if local_path.exists():
        resolved = local_path.resolve()
        canonical_source = str(resolved)
        if resolved.is_dir():
            source_type = SourceType.LOCAL_DIR
            fallback_name = resolved.name
            _copy_local_directory_safe(resolved, quarantine_root, config)
        elif resolved.is_file() and resolved.name.lower() == "skill.md":
            source_type = SourceType.LOCAL_SKILL_MD
            limited_coverage = True
            limited_reason = (
                "Individual SKILL.md file provides limited coverage (no sibling scripts/manifests)."
            )
            fallback_name = resolved.parent.name or "standalone-skill"
            shutil.copy2(resolved, quarantine_root / "SKILL.md")
        elif resolved.is_file() and resolved.name.lower().endswith(
            (".zip", ".tar.gz", ".tgz", ".tar", ".tar.bz2", ".tar.xz")
        ):
            source_type = SourceType.LOCAL_ARCHIVE
            fallback_name = resolved.stem.replace(".tar", "")
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                extract_archive_safe(resolved, tmp_path, config.limits)
                _copy_local_directory_safe(
                    _normalize_extracted_root(tmp_path), quarantine_root, config
                )
        else:
            shutil.rmtree(quarantine_root, ignore_errors=True)
            raise AcquisitionError(f"Unsupported local source type: {resolved}")

    elif _is_archive_url(source):
        privacy.require_egress(
            destination=source,
            data_class="artifact_download",
            purpose="Download remote skill archive into local quarantine",
            contains_skill_content=False,
        )
        source_type = SourceType.HTTPS_ARCHIVE
        source_url = source
        parsed = urlparse(source)
        fallback_name = Path(parsed.path).name.split(".", 1)[0] or "remote-skill"
        data, final_url = safe_fetch_bytes(
            source,
            max_bytes=config.limits.max_download_bytes,
            max_redirects=config.limits.max_redirects,
            timeout=config.limits.request_timeout_seconds,
            allow_http=config.limits.allow_http_for_tests,
        )
        canonical_source = final_url
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            archive_file = tmp_path / (Path(parsed.path).name or "download.zip")
            archive_file.write_bytes(data)
            extracted = tmp_path / "extracted"
            extract_archive_safe(archive_file, extracted, config.limits)
            _copy_local_directory_safe(
                _normalize_extracted_root(extracted), quarantine_root, config
            )

    elif _is_git_url(source):
        if privacy.mode == PrivacyMode.LOCAL_ONLY:
            shutil.rmtree(quarantine_root, ignore_errors=True)
            raise AcquisitionError("Remote Git acquisition is blocked in LOCAL-ONLY privacy mode.")
        privacy.require_egress(
            destination=source,
            data_class="git_clone",
            purpose="Clone remote Git repository without hooks into local quarantine",
            contains_skill_content=False,
        )
        git_bin = resolve_executable("git")
        if not git_bin:
            shutil.rmtree(quarantine_root, ignore_errors=True)
            raise AcquisitionError(
                "Git executable is not installed on this host; cannot clone remote repository."
            )
        source_type = SourceType.GIT_REPO
        source_url = source
        fallback_name = Path(urlparse(source).path).stem.replace(".git", "") or "git-skill"
        with tempfile.TemporaryDirectory() as tmp:
            clone_dir = Path(tmp) / "repo"
            cmd = [
                git_bin,
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.symlinks=false",
                "clone",
                "--depth",
                "1",
                "--no-recurse-submodules",
                source,
                str(clone_dir),
            ]
            res = run_safe(cmd, timeout=120)
            if res.returncode != 0:
                shutil.rmtree(quarantine_root, ignore_errors=True)
                raise AcquisitionError(f"git clone failed: {res.stderr.strip()}")
            if ref:
                chk = run_safe(
                    [git_bin, "-C", str(clone_dir), "checkout", "--detach", ref], timeout=60
                )
                if chk.returncode != 0:
                    shutil.rmtree(quarantine_root, ignore_errors=True)
                    raise AcquisitionError(f"git checkout {ref!r} failed: {chk.stderr.strip()}")
            rev = run_safe([git_bin, "-C", str(clone_dir), "rev-parse", "HEAD"], timeout=30)
            if rev.returncode == 0:
                commit = rev.stdout.strip()
            _copy_local_directory_safe(clone_dir, quarantine_root, config)
    else:
        shutil.rmtree(quarantine_root, ignore_errors=True)
        raise AcquisitionError(f"Source not found or unsupported format: {source!r}")

    skill_name, version = _extract_skill_metadata(quarantine_root, fallback_name)
    files, total_size = _build_file_inventory(quarantine_root)
    bundle_sha256 = sha256_directory(quarantine_root)

    return ArtifactManifest(
        artifact_id=artifact_id,
        canonical_source=canonical_source,
        source_type=source_type,
        source_url=source_url,
        commit=commit,
        version=version,
        skill_name=skill_name,
        limited_coverage=limited_coverage,
        limited_coverage_reason=limited_reason,
        quarantine_path=str(quarantine_root),
        bundle_sha256=bundle_sha256,
        file_count=len(files),
        total_size_bytes=total_size,
        files=files,
    )
