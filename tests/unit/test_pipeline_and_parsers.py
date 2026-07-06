from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
import respx
from httpx import Response

from xray_subscription_analyzer.config import AppConfig
from xray_subscription_analyzer.decoders.base64 import maybe_decode_base64
from xray_subscription_analyzer.fetchers.http import fetch_url
from xray_subscription_analyzer.models import SourceInput
from xray_subscription_analyzer.parsers.share_links import parse_share_links
from xray_subscription_analyzer.parsers.xray_json import parse_xray_document
from xray_subscription_analyzer.pipeline import inspect_input


def _sample_links() -> str:
    return Path("tests/sanitized_samples/live_vless_subscription.txt").read_text(encoding="utf-8")


def test_base64_decoding() -> None:
    payload = base64.urlsafe_b64encode(_sample_links().encode("utf-8")).rstrip(b"=")

    decoded, stages = maybe_decode_base64(payload, limits=AppConfig().limits)

    assert decoded.decode("utf-8").startswith("vless://")
    assert [stage.name for stage in stages] == ["base64[1]"]


def test_vless_parsing_live_shape() -> None:
    parsed = parse_share_links(_sample_links())

    assert len(parsed) == 3
    assert [item.connection.protocol for item in parsed if item.connection] == [
        "vless",
        "vless",
        "vless",
    ]
    transports = [item.stream_settings.network.value for item in parsed if item.stream_settings]
    assert transports == ["tcp", "xhttp", "grpc"]
    xhttp = parsed[1].stream_settings.xhttp_settings
    assert xhttp is not None
    assert xhttp["extra"]["decoded"]["xmux"]["maxConnections"] == 0
    assert xhttp["extra"]["decoded"]["xPaddingBytes"] == "32-64"


def test_xray_json_parsing_preserves_mux_stream_sockopt_and_actions() -> None:
    document = {
        "dns": {"servers": ["1.1.1.1"], "disableCache": False},
        "routing": {
            "rules": [{"type": "field", "outboundTag": "direct"}],
            "balancers": [{"tag": "auto", "selector": ["proxy"]}],
        },
        "outbounds": [
            {
                "protocol": "vless",
                "tag": "proxy",
                "settings": {
                    "vnext": [
                        {
                            "address": "edge.example.com",
                            "port": 443,
                            "users": [
                                {
                                    "id": "11111111-1111-4111-8111-111111111111",
                                    "encryption": "none",
                                    "flow": "xtls-rprx-vision",
                                }
                            ],
                        }
                    ]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {"serverName": "front.example.com"},
                    "sockopt": {
                        "tcpNoDelay": True,
                        "tcpCongestion": "",
                        "tcpMptcp": False,
                        "mark": 0,
                    },
                    "tcpSettings": {"header": {"type": "none"}},
                    "futureTransportField": [],
                },
                "mux": {"enabled": False, "concurrency": 0, "unknownMux": {}},
                "futureOutboundField": "",
            },
            {"protocol": "freedom", "tag": "direct"},
            {"protocol": "blackhole", "tag": "block"},
            {"protocol": "dns", "tag": "dns-out"},
        ],
        "futureRoot": {},
    }

    parsed, unknowns = parse_xray_document(document)

    assert len(parsed) == 4
    assert [item.action for item in parsed] == ["proxy", "direct", "block", "dns"]
    proxy = parsed[0]
    assert proxy.mux is not None
    assert proxy.mux.enabled is not None
    assert proxy.mux.enabled.value is False
    assert proxy.mux.concurrency is not None
    assert proxy.mux.concurrency.value == 0
    assert proxy.stream_settings is not None
    assert proxy.stream_settings.sockopt == {
        "tcpNoDelay": True,
        "tcpCongestion": "",
        "tcpMptcp": False,
        "mark": 0,
    }
    assert proxy.stream_settings.unknown_fields[0].key == "futureTransportField"
    assert proxy.unknown_fields[0].key == "futureOutboundField"
    assert unknowns[0].key == "futureRoot"


@pytest.mark.asyncio
@respx.mock
async def test_fetch_authorized_url_with_mocked_http() -> None:
    url = "https://subscription.example.com/token"
    body = base64.urlsafe_b64encode(_sample_links().encode("utf-8"))
    respx.get(url).mock(
        return_value=Response(200, content=body, headers={"content-type": "text/plain"})
    )
    source = SourceInput(kind="url", display="https://subscription.example.com/[REDACTED]")

    payload, result = await fetch_url(
        url,
        source=source,
        headers={"Accept": "*/*", "Accept-Encoding": "gzip, deflate"},
        limits=AppConfig().limits,
    )

    assert payload == body
    assert result.status_code == 200
    assert result.response_size == len(body)


@pytest.mark.asyncio
@respx.mock
async def test_pipeline_report_generation_markdown_and_json(tmp_path: Path) -> None:
    url = "https://subscription.example.com/token"
    payload = base64.urlsafe_b64encode(_sample_links().encode("utf-8"))
    respx.get(url).mock(
        return_value=Response(200, content=payload, headers={"content-type": "text/plain"})
    )
    markdown_path = tmp_path / "report.md"
    json_path = tmp_path / "report.json"

    markdown_report = await inspect_input(
        url,
        profile_name="generic",
        output=markdown_path,
        output_format="markdown",
        config=AppConfig(),
    )
    respx.get(url).mock(
        return_value=Response(200, content=payload, headers={"content-type": "text/plain"})
    )
    await inspect_input(
        url,
        profile_name="generic",
        output=json_path,
        output_format="json",
        config=AppConfig(),
    )

    markdown = markdown_path.read_text(encoding="utf-8")
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert len(markdown_report.configurations) == 3
    assert "# Subscription Analysis Report" in markdown
    assert "#### XHTTP Settings" in markdown
    assert "SANITIZED_PUBLIC_KEY" not in markdown
    assert data["summary"]["configuration_count"] == 3
    assert data["summary"]["transport_types"] == ["grpc", "tcp", "xhttp"]
    assert "findings" in data


@pytest.mark.asyncio
async def test_xray_json_report_includes_dns_routing_balancers_and_actions(
    tmp_path: Path,
) -> None:
    document = {
        "dns": {"servers": ["1.1.1.1"], "disableCache": False},
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [{"type": "field", "domain": ["example.com"], "outboundTag": "direct"}],
            "balancers": [{"tag": "auto", "selector": ["proxy"]}],
        },
        "outbounds": [
            {
                "protocol": "vless",
                "tag": "proxy",
                "settings": {
                    "vnext": [
                        {
                            "address": "edge.example.com",
                            "port": 443,
                            "users": [{"id": "id", "encryption": "none"}],
                        }
                    ]
                },
                "streamSettings": {"network": "tcp", "security": "reality"},
            },
            {"protocol": "freedom", "tag": "direct"},
            {"protocol": "blackhole", "tag": "block"},
        ],
    }
    markdown_path = tmp_path / "xray.md"
    json_path = tmp_path / "xray.json"

    await inspect_input(
        json.dumps(document),
        profile_name="generic",
        output=markdown_path,
        output_format="markdown",
        config=AppConfig(),
    )
    await inspect_input(
        json.dumps(document),
        profile_name="generic",
        output=json_path,
        output_format="json",
        config=AppConfig(),
    )

    markdown = markdown_path.read_text(encoding="utf-8")
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert "## DNS" in markdown
    assert "## Routing" in markdown
    assert "## Balancers" in markdown
    assert "- direct: freedom" in markdown
    assert data["dns_policy"]["servers"] == ["1.1.1.1"]
    assert data["routing_policy"]["rules"][0]["action"] == "direct"
    assert data["balancers"][0]["tag"] == "auto"
