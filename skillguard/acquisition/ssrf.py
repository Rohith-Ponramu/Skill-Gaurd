"""SSRF protection and safe redirect validation for remote acquisitions."""

from __future__ import annotations

import ipaddress
import socket
import urllib.error
import urllib.request
from urllib.parse import urljoin, urlparse


class SSRFBlockedError(ValueError):
    """Raised when a URL resolves to a prohibited network destination."""


_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata.goog",
    }
)


def is_ip_blocked(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP address is private, loopback, link-local, or reserved."""
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def validate_url(
    url: str,
    *,
    allow_http: bool = False,
    resolver=socket.getaddrinfo,
) -> str:
    """Validate URL scheme, hostname, and resolved IP addresses against SSRF."""
    parsed = urlparse(url)
    allowed_schemes = ("https", "http") if allow_http else ("https",)
    if parsed.scheme.lower() not in allowed_schemes:
        raise SSRFBlockedError(
            f"Disallowed URL scheme: {parsed.scheme!r} (allowed: {allowed_schemes})"
        )

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFBlockedError(f"URL missing hostname: {url!r}")
    if hostname in _BLOCKED_HOSTNAMES or hostname.endswith(".local"):
        raise SSRFBlockedError(f"Blocked internal hostname: {hostname!r}")

    # Direct IP literal check before DNS lookup
    try:
        ip_literal = ipaddress.ip_address(hostname)
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        if is_ip_blocked(ip_literal):
            raise SSRFBlockedError(f"Blocked private/internal IP literal: {ip_literal}")
        return url

    try:
        addr_infos = resolver(hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
    except socket.gaierror as exc:
        raise SSRFBlockedError(f"Failed to resolve hostname {hostname!r}: {exc}") from exc

    if not addr_infos:
        raise SSRFBlockedError(f"No DNS records returned for {hostname!r}")

    for info in addr_infos:
        raw_ip = info[4][0]
        ip_obj = ipaddress.ip_address(raw_ip)
        if is_ip_blocked(ip_obj):
            raise SSRFBlockedError(f"Hostname {hostname!r} resolved to blocked IP {ip_obj}")

    return url


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def safe_fetch_bytes(
    url: str,
    *,
    max_bytes: int,
    max_redirects: int = 5,
    timeout: int = 30,
    allow_http: bool = False,
    headers: dict[str, str] | None = None,
    resolver=socket.getaddrinfo,
) -> tuple[bytes, str]:
    """Fetch URL content while validating every redirect hop and enforcing size caps."""
    current_url = url
    opener = urllib.request.build_opener(_NoRedirectHandler())
    req_headers = {"User-Agent": "SkillGuard/0.1.0"}
    if headers:
        req_headers.update(headers)

    for _ in range(max_redirects + 1):
        validate_url(current_url, allow_http=allow_http, resolver=resolver)
        req = urllib.request.Request(current_url, headers=req_headers, method="GET")  # noqa: S310
        try:
            with opener.open(req, timeout=timeout) as resp:
                data = bytearray()
                while chunk := resp.read(65536):
                    data.extend(chunk)
                    if len(data) > max_bytes:
                        raise ValueError(
                            f"Download exceeded max_download_bytes limit ({max_bytes})"
                        )
                return bytes(data), current_url
        except urllib.error.HTTPError as exc:
            if exc.code in (301, 302, 303, 307, 308):
                location = exc.headers.get("Location")
                if not location:
                    raise ValueError(f"Redirect HTTP {exc.code} missing Location header") from exc
                current_url = urljoin(current_url, location)
                continue
            raise

    raise ValueError(f"Exceeded maximum redirects ({max_redirects}) for {url}")
