"""Safe ZIP and TAR/GZIP archive extraction with traversal, symlink, and bomb guards."""

from __future__ import annotations

import stat
import tarfile
import zipfile
from pathlib import Path

from skillguard.config import AcquisitionLimits
from skillguard.utils.paths import resolve_within_root


class ArchiveSecurityError(ValueError):
    """Raised when an archive violates extraction security constraints."""


def _check_ratio(compressed: int, uncompressed: int, max_ratio: float, member: str) -> None:
    if uncompressed <= 0:
        return
    if compressed <= 0:
        if uncompressed > 1024 * 1024:
            raise ArchiveSecurityError(
                f"Archive bomb suspected for {member!r}: 0 compressed vs {uncompressed} bytes"
            )
        return
    ratio = uncompressed / compressed
    if ratio > max_ratio:
        raise ArchiveSecurityError(
            f"Archive bomb suspected for {member!r}: compression ratio {ratio:.1f}x > {max_ratio:.1f}x"
        )


def extract_zip_safe(archive_path: Path, dest_dir: Path, limits: AcquisitionLimits) -> int:
    """Safely extract a ZIP archive enforcing path, symlink, count, and bomb limits."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    total_extracted = 0
    file_count = 0

    with zipfile.ZipFile(archive_path, "r") as zf:
        for info in zf.infolist():
            # Detect symlinks stored via Unix external attributes
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                raise ArchiveSecurityError(f"Symlink entry rejected in ZIP: {info.filename!r}")

            if info.is_dir():
                if info.filename not in ("", ".", "./"):
                    target_dir = resolve_within_root(dest_dir, info.filename)
                    target_dir.mkdir(parents=True, exist_ok=True)
                continue

            file_count += 1
            if file_count > limits.max_file_count:
                raise ArchiveSecurityError(
                    f"Archive exceeds max_file_count limit ({limits.max_file_count})"
                )

            if info.file_size > limits.max_single_file_bytes:
                raise ArchiveSecurityError(
                    f"Member {info.filename!r} exceeds max_single_file_bytes ({limits.max_single_file_bytes})"
                )
            _check_ratio(
                info.compress_size, info.file_size, limits.max_compression_ratio, info.filename
            )

            target_path = resolve_within_root(dest_dir, info.filename)
            target_path.parent.mkdir(parents=True, exist_ok=True)

            with zf.open(info, "r") as src, target_path.open("wb") as dst:
                member_written = 0
                while chunk := src.read(65536):
                    member_written += len(chunk)
                    total_extracted += len(chunk)
                    if member_written > limits.max_single_file_bytes:
                        raise ArchiveSecurityError(
                            f"Actual extracted size of {info.filename!r} exceeded limit"
                        )
                    if total_extracted > limits.max_extracted_bytes:
                        raise ArchiveSecurityError(
                            f"Total extracted archive size exceeded {limits.max_extracted_bytes} bytes"
                        )
                    if (
                        info.compress_size > 0
                        and (member_written / info.compress_size) > limits.max_compression_ratio
                    ):
                        raise ArchiveSecurityError(
                            f"Actual compression ratio of {info.filename!r} exceeded limit"
                        )
                    dst.write(chunk)

    return file_count


def extract_tar_safe(archive_path: Path, dest_dir: Path, limits: AcquisitionLimits) -> int:
    """Safely extract a TAR/TAR.GZ archive rejecting links, devices, traversal, and bombs."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    total_extracted = 0
    file_count = 0

    with tarfile.open(archive_path, "r:*") as tf:
        for member in tf.getmembers():
            if member.issym() or member.islnk():
                raise ArchiveSecurityError(f"Link entry rejected in TAR: {member.name!r}")
            if member.isdev() or member.ischr() or member.isblk() or member.isfifo():
                raise ArchiveSecurityError(f"Special device/FIFO rejected in TAR: {member.name!r}")
            if member.isdir():
                if member.name not in ("", ".", "./"):
                    target_dir = resolve_within_root(dest_dir, member.name)
                    target_dir.mkdir(parents=True, exist_ok=True)
                continue
            if not member.isfile():
                raise ArchiveSecurityError(f"Unsupported TAR entry type: {member.name!r}")

            file_count += 1
            if file_count > limits.max_file_count:
                raise ArchiveSecurityError(
                    f"Archive exceeds max_file_count limit ({limits.max_file_count})"
                )
            if member.size > limits.max_single_file_bytes:
                raise ArchiveSecurityError(
                    f"Member {member.name!r} exceeds max_single_file_bytes ({limits.max_single_file_bytes})"
                )

            target_path = resolve_within_root(dest_dir, member.name)
            target_path.parent.mkdir(parents=True, exist_ok=True)

            src = tf.extractfile(member)
            if src is None:
                continue
            with src, target_path.open("wb") as dst:
                member_written = 0
                while chunk := src.read(65536):
                    member_written += len(chunk)
                    total_extracted += len(chunk)
                    if member_written > limits.max_single_file_bytes:
                        raise ArchiveSecurityError(
                            f"Actual extracted size of {member.name!r} exceeded limit"
                        )
                    if total_extracted > limits.max_extracted_bytes:
                        raise ArchiveSecurityError(
                            f"Total extracted archive size exceeded {limits.max_extracted_bytes} bytes"
                        )
                    dst.write(chunk)

    return file_count


def extract_archive_safe(archive_path: Path, dest_dir: Path, limits: AcquisitionLimits) -> int:
    """Dispatch safe extraction based on archive format."""
    lower = archive_path.name.lower()
    if lower.endswith(".zip") or zipfile.is_zipfile(archive_path):
        return extract_zip_safe(archive_path, dest_dir, limits)
    if lower.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz")):
        return extract_tar_safe(archive_path, dest_dir, limits)
    raise ArchiveSecurityError(f"Unsupported archive format: {archive_path.name}")
