"""Input classification and loading."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

from xray_subscription_analyzer.errors import SourceConfigurationError
from xray_subscription_analyzer.logging import redact_value
from xray_subscription_analyzer.models import SourceInput
from xray_subscription_analyzer.security.ssrf import validate_subscription_url


def classify_input(
    value: str,
    *,
    profile: str,
    allow_private_sources: bool = False,
) -> SourceInput:
    """Classify one user input while preserving a redacted display value."""

    stripped = value.strip()
    parsed = urlsplit(stripped)
    if parsed.scheme in {"http", "https"}:
        validate_subscription_url(stripped, allow_private=allow_private_sources)
        return SourceInput(kind="url", display=str(redact_value(stripped)), profile=profile)
    if parsed.scheme == "happ":
        return SourceInput(
            kind="encrypted_link", display=str(redact_value(stripped)), profile=profile
        )
    if stripped == "-":
        return SourceInput(kind="stdin", display="stdin", profile=profile)
    path = Path(stripped).expanduser()
    if path.exists():
        if not path.is_file():
            raise SourceConfigurationError("Input path is not a regular file.")
        return SourceInput(kind="file", display=str(path), profile=profile)
    return SourceInput(kind="raw", display="inline payload", profile=profile)


def load_local_payload(value: str, source: SourceInput) -> bytes:
    """Load non-URL input bytes."""

    if source.kind == "file":
        return Path(value).expanduser().read_bytes()
    if source.kind == "raw":
        return value.encode("utf-8")
    raise SourceConfigurationError(f"Cannot load local payload for source kind {source.kind}.")
