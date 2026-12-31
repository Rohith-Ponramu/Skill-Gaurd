"""Security tests: traversal, archive bombs, symlinks, SSRF, redaction, privacy."""

from __future__ import annotations

import ipaddress
import socket
import stat
import tarfile
import zipfile
from io import BytesIO
from pathlib import Path

import pytest

from skillguard.acquisition.archive import ArchiveSecurityError, extract_tar_safe, extract_zip_safe
from skillguard.acquisition.ssrf import SSRFBlockedError, is_ip_blocked, validate_url
from skillguard.config import AcquisitionLimits
from skillguard.models import PrivacyMode
from skillguard.privacy.controller import PrivacyController
from skillguard.privacy.redactor import redact_secrets
from skillguard.utils.paths import (
    UnsafePathError,
    sanitize_skill_name,
    validate_relative_member_path,
)


def test_zip_path_traversal_blocked(tmp_path: Path) -> None:
    archive = tmp_path / "evil.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("../../outside.txt", "pwned")
    with pytest.raises((UnsafePathError, ArchiveSecurityError)):
        extract_zip_safe(archive, tmp_path / "out", AcquisitionLimits())


def test_zip_windows_reserved_name_blocked(tmp_path: Path) -> None:
    archive = tmp_path / "reserved.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("CON.txt", "bad")
    with pytest.raises(UnsafePathError):
        extract_zip_safe(archive, tmp_path / "out", AcquisitionLimits())


def test_zip_symlink_blocked(tmp_path: Path) -> None:
    archive = tmp_path / "sym.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        info = zipfile.ZipInfo("link")
        info.create_system = 3  # Unix
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, "/etc/passwd")
    with pytest.raises(ArchiveSecurityError):
        extract_zip_safe(archive, tmp_path / "out", AcquisitionLimits())


def test_zip_bomb_ratio_blocked(tmp_path: Path) -> None:
    archive = tmp_path / "bomb.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.txt", b"0" * (2 * 1024 * 1024))
    limits = AcquisitionLimits(max_compression_ratio=10.0)
    with pytest.raises(ArchiveSecurityError, match="ratio"):
        extract_zip_safe(archive, tmp_path / "out", limits)


def test_tar_symlink_blocked(tmp_path: Path) -> None:
    archive = tmp_path / "sym.tar"
    with tarfile.open(archive, "w") as tf:
        info = tarfile.TarInfo("evil_link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/shadow"
        tf.addfile(info)
    with pytest.raises(ArchiveSecurityError):
        extract_tar_safe(archive, tmp_path / "out", AcquisitionLimits())


def test_tar_file_size_limit(tmp_path: Path) -> None:
    archive = tmp_path / "big.tar"
    payload = b"A" * 2048
    with tarfile.open(archive, "w") as tf:
        info = tarfile.TarInfo("big.txt")
        info.size = len(payload)
        tf.addfile(info, BytesIO(payload))
    limits = AcquisitionLimits(max_single_file_bytes=512)
    with pytest.raises(ArchiveSecurityError):
        extract_tar_safe(archive, tmp_path / "out", limits)


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://example.com/skill.zip",
        "https://localhost/skill.zip",
        "https://127.0.0.1/skill.zip",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/internal.zip",
        "https://192.168.1.1/router.zip",
        "file:///etc/passwd",
    ],
)
def test_ssrf_blocks_disallowed_urls(bad_url: str) -> None:
    with pytest.raises(SSRFBlockedError):
        validate_url(bad_url)


def test_ssrf_blocks_dns_rebinding_to_private_ip() -> None:
    def fake_resolver(host: str, port: int):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    with pytest.raises(SSRFBlockedError):
        validate_url("https://rebind.attacker.example/skill.zip", resolver=fake_resolver)


def test_is_ip_blocked() -> None:
    assert is_ip_blocked(ipaddress.ip_address("10.1.2.3"))
    assert is_ip_blocked(ipaddress.ip_address("::1"))
    assert not is_ip_blocked(ipaddress.ip_address("93.184.216.34"))


def test_windows_path_validation() -> None:
    with pytest.raises(UnsafePathError):
        validate_relative_member_path(r"C:\Windows\System32\cmd.exe")
    with pytest.raises(UnsafePathError):
        validate_relative_member_path("foo:stream")
    with pytest.raises(UnsafePathError):
        validate_relative_member_path("dir/file.")
    assert sanitize_skill_name("CON") == "skill-CON"


def test_secret_redaction() -> None:
    raw = (
        "token=ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD "
        "openai=sk-1234567890abcdefghijklmnop "
        "aws=AKIAIOSFODNN7EXAMPLE "
        "Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456"
    )
    redacted = redact_secrets(raw)
    assert "ghp_" not in redacted
    assert "sk-123456" not in redacted
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert "abcdefghijklmnopqrstuvwxyz123456" not in redacted
    assert "[REDACTED" in redacted


def test_local_only_blocks_all_egress() -> None:
    pc = PrivacyController(mode=PrivacyMode.LOCAL_ONLY)
    assert not pc.check_egress(
        destination="https://api.osv.dev/v1/querybatch",
        data_class="package_metadata",
        purpose="vuln lookup",
    )
    assert len(pc.events) == 1
    assert pc.events[0].allowed is False


def test_standard_mode_requires_consent_for_skill_content() -> None:
    pc_no_cb = PrivacyController(mode=PrivacyMode.STANDARD)
    assert not pc_no_cb.check_egress(
        destination="https://api.example.com/llm",
        data_class="skill_content",
        purpose="semantic review",
        contains_skill_content=True,
    )
    assert pc_no_cb.check_egress(
        destination="https://api.osv.dev/v1/querybatch",
        data_class="package_metadata",
        purpose="osv",
        contains_skill_content=False,
    )
