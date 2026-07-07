"""Deterministic format detection."""

from __future__ import annotations

import re

from xray_subscription_analyzer.models import DetectionResult

LINK_RE = re.compile(
    rb"\b(vless|vmess|trojan|ss|socks|hysteria2|hy2|hysteria2\+realm|"
    rb"hysteria2\+realm\+http)://",
    re.IGNORECASE,
)
LINE_LINK_RE = re.compile(
    rb"^\s*(vless|vmess|trojan|ss|socks|https?|hysteria2|hy2|hysteria2\+realm|"
    rb"hysteria2\+realm\+http)://",
    re.IGNORECASE,
)
BASE64_RE = re.compile(rb"^[A-Za-z0-9_\-+/=\s]+$")


def detect_payload(payload: bytes) -> DetectionResult:
    """Classify a payload without trusting content type alone."""

    stripped = payload.strip()
    diagnostics: list[str] = []
    if not stripped:
        return DetectionResult(detected_type="empty", confidence=1.0, diagnostics=["empty payload"])
    if stripped[:1] in {b"{", b"["}:
        return DetectionResult(detected_type="json", confidence=0.9, diagnostics=["JSON prefix"])
    lines = [line.strip() for line in stripped.splitlines() if line.strip()]
    content_lines = [line for line in lines if not line.startswith(b"#")]
    if content_lines and all(LINE_LINK_RE.match(line) for line in content_lines):
        return DetectionResult(
            detected_type="line_delimited_proxy_links",
            confidence=0.98,
            diagnostics=["one proxy link per non-comment line"],
        )
    if LINK_RE.search(stripped):
        return DetectionResult(
            detected_type="links", confidence=0.95, diagnostics=["share-link marker"]
        )
    if BASE64_RE.match(stripped) and len(stripped) >= 16:
        diagnostics.append("base64 alphabet")
        return DetectionResult(detected_type="base64", confidence=0.75, diagnostics=diagnostics)
    return DetectionResult(detected_type="text", confidence=0.4, diagnostics=["fallback text"])
