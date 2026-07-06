"""Bounded Base64 decoding."""

from __future__ import annotations

import base64
import binascii

from xray_subscription_analyzer.config import Limits
from xray_subscription_analyzer.models import DecodingStage


def maybe_decode_base64(payload: bytes, *, limits: Limits) -> tuple[bytes, list[DecodingStage]]:
    """Decode nested Base64 while bounded and only while decoding reveals useful text."""

    current = payload.strip()
    stages: list[DecodingStage] = []
    for depth in range(limits.max_decode_depth):
        decoded = _try_decode(current)
        if decoded is None or decoded == current:
            break
        if len(decoded) > limits.max_decoded_bytes:
            break
        stages.append(
            DecodingStage(
                name=f"base64[{depth + 1}]",
                input_size=len(current),
                output_size=len(decoded),
                diagnostics=["decoded with padded standard/url-safe alphabet"],
            )
        )
        current = decoded.strip()
    return current, stages


def _try_decode(value: bytes) -> bytes | None:
    compact = b"".join(value.split())
    if len(compact) < 8:
        return None
    padded = compact + b"=" * ((4 - len(compact) % 4) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded)
    except (binascii.Error, ValueError):
        return None
    if not decoded:
        return None
    try:
        text = decoded.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not any(marker in text for marker in ("//", "{", "[", "\n")):
        return None
    return decoded
