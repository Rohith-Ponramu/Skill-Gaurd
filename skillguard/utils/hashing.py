"""SHA-256 hashing helpers for files and immutable skill bundles."""

from __future__ import annotations

import hashlib
from pathlib import Path

_CHUNK_SIZE = 65536


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(_CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_directory(directory: Path) -> str:
    """Compute a deterministic SHA-256 hash over all files in a directory.

    Includes normalized POSIX relative path, size, and content digest so any
    added, removed, renamed, or modified file changes the bundle digest.
    """
    digest = hashlib.sha256()
    entries = sorted(
        (p for p in directory.rglob("*") if p.is_file() and not p.is_symlink()),
        key=lambda p: p.relative_to(directory).as_posix(),
    )
    for file_path in entries:
        rel = file_path.relative_to(directory).as_posix()
        file_hash = sha256_file(file_path)
        size = file_path.stat().st_size
        digest.update(f"{rel}\0{size}\0{file_hash}\n".encode())
    return digest.hexdigest()
