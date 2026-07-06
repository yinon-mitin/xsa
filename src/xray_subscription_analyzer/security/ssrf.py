"""SSRF protections for user-provided subscription URLs."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

from xray_subscription_analyzer.errors import SourceConfigurationError, SsrfProtectionError

UNSAFE_HOSTS = {"localhost", "localhost.localdomain"}


def validate_subscription_url(value: str, *, allow_private: bool = False) -> None:
    """Validate that a subscription URL uses a supported scheme and safe target."""

    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"}:
        raise SourceConfigurationError(f"Unsupported subscription URL scheme: {parsed.scheme}")
    if not parsed.hostname:
        raise SourceConfigurationError("Subscription URL must include a hostname.")
    if parsed.username or parsed.password:
        raise SourceConfigurationError("Credentials in subscription URLs are not supported.")
    _validate_hostname(parsed.hostname, allow_private=allow_private)


def _validate_hostname(hostname: str, *, allow_private: bool) -> None:
    normalized = hostname.strip().lower().rstrip(".")
    if normalized in UNSAFE_HOSTS:
        raise SsrfProtectionError("Loopback subscription targets are blocked by default.")
    try:
        _validate_ip(ipaddress.ip_address(normalized), allow_private=allow_private)
        return
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(normalized, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return
    for info in infos:
        address = info[4][0]
        try:
            _validate_ip(ipaddress.ip_address(address), allow_private=allow_private)
        except ValueError:
            continue


def _validate_ip(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private: bool,
) -> None:
    if (
        address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
    ):
        raise SsrfProtectionError("Unsafe local subscription targets are blocked by default.")
    if not allow_private and address.is_private:
        raise SsrfProtectionError("Private-network subscription targets require explicit opt-in.")
