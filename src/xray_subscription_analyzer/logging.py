"""Structured logging with irreversible secret redaction."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import structlog

TOKEN_RE = re.compile(
    r"(?i)(uuid|password|passwd|token|key|secret|authorization|cookie|auth|"
    r"obfs-password|pinSHA256|clientKey)=([^&\s]+)"
)
UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
PROXY_LINK_RE = re.compile(
    r"\b(vless|vmess|trojan|ss|socks|hysteria2|hy2|hysteria2\+realm|"
    r"hysteria2\+realm\+http)://[^\s]+",
    re.IGNORECASE,
)


def redact_value(value: Any) -> Any:
    """Return a log-safe representation of common secret-bearing values."""

    if isinstance(value, str):
        redacted = _redact_url(value)
        redacted = PROXY_LINK_RE.sub(lambda match: f"{match.group(1)}://[REDACTED]", redacted)
        redacted = TOKEN_RE.sub(lambda match: f"{match.group(1)}=[REDACTED]", redacted)
        return UUID_RE.sub("[UUID-REDACTED]", redacted)
    if isinstance(value, Mapping):
        return {key: redact_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    return value


def _redact_url(value: str) -> str:
    try:
        parsed = urlsplit(value)
    except ValueError:
        return value
    if parsed.scheme not in {"http", "https", "happ"} or not parsed.netloc:
        return value
    safe_path = "/[REDACTED]" if parsed.path and parsed.path != "/" else parsed.path
    return urlunsplit((parsed.scheme, parsed.netloc, safe_path, "", ""))


def _redact_processor(
    _logger: Any,
    _method_name: str,
    event_dict: dict[str, Any],
) -> dict[str, Any]:
    return {key: redact_value(value) for key, value in event_dict.items()}


def configure_logging(*, json_logs: bool = False, verbose: bool = False) -> None:
    """Configure structlog for console or JSON output."""

    processors: list[Any] = [
        _redact_processor,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
    ]
    processors.append(
        structlog.processors.JSONRenderer() if json_logs else structlog.dev.ConsoleRenderer()
    )
    structlog.configure(
        processors=processors,
        wrapper_class=structlog.make_filtering_bound_logger(10 if verbose else 20),
        cache_logger_on_first_use=True,
    )
