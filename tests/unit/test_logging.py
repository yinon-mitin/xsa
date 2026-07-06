from __future__ import annotations

from xray_subscription_analyzer.logging import redact_value


def test_redacts_authorized_subscription_shape() -> None:
    value = "https://fl-sub.yifilter.uk/example-token"

    assert redact_value(value) == "https://fl-sub.yifilter.uk/[REDACTED]"


def test_redacts_proxy_links_and_uuid() -> None:
    value = "vless://00000000-0000-4000-8000-000000000000@example.com:443?password=x"

    redacted = redact_value(value)

    assert "00000000-0000-4000-8000-000000000000" not in redacted
    assert "password=x" not in redacted
    assert redacted.startswith("vless://[REDACTED]")
