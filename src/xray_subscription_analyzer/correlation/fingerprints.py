"""Canonical fingerprints for deduplication and historical comparison."""

from __future__ import annotations

import hashlib
from typing import Any

import orjson

from xray_subscription_analyzer.models import NormalizedConfiguration


def canonical_json(value: Any) -> bytes:
    """Serialize a value as stable canonical JSON."""

    return orjson.dumps(value, option=orjson.OPT_SORT_KEYS)


def sha256_fingerprint(value: Any) -> str:
    """Return the SHA-256 fingerprint of canonical JSON."""

    return hashlib.sha256(canonical_json(value)).hexdigest()


def connection_fingerprint(configuration: NormalizedConfiguration) -> str:
    """Fingerprint endpoint-facing connection identity without credentials."""

    connection = configuration.connection
    return sha256_fingerprint(
        {
            "protocol": connection.protocol,
            "address": connection.address,
            "port": connection.port,
            "flow": connection.flow,
            "encryption": connection.encryption,
        }
    )


def transport_fingerprint(configuration: NormalizedConfiguration) -> str:
    """Fingerprint source-faithful transport settings."""

    stream = configuration.stream_settings
    mux = configuration.mux
    return sha256_fingerprint(
        {
            "stream": stream.source_faithful if stream else {},
            "mux": mux.source_faithful if mux else {},
        }
    )


def semantic_fingerprint(configuration: NormalizedConfiguration) -> str:
    """Fingerprint the non-presentation semantics used for deduplication."""

    return sha256_fingerprint(
        {
            "connection": connection_fingerprint(configuration),
            "transport": transport_fingerprint(configuration),
        }
    )
