"""Sanitize source-faithful structures before reports or storage."""

from __future__ import annotations

from typing import Any

SENSITIVE_KEYS = {
    "id",
    "uuid",
    "password",
    "pass",
    "passwd",
    "email",
    "pbk",
    "publicKey",
    "shortId",
    "sid",
    "authorization",
    "cookie",
    "auth",
    "obfs-password",
    "pinSHA256",
    "clientKey",
    "client_key",
    "clientKeyPath",
    "token",
}


def sanitize_source_structure(value: Any) -> Any:
    """Recursively redact credential-bearing values while preserving shape."""

    if isinstance(value, dict):
        return {
            str(key): "[REDACTED]"
            if str(key) in SENSITIVE_KEYS
            else sanitize_source_structure(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [sanitize_source_structure(item) for item in value]
    return value
