from __future__ import annotations

import json
from pathlib import Path

import pytest

from xray_subscription_analyzer.config import AppConfig
from xray_subscription_analyzer.pipeline import inspect_input


@pytest.mark.asyncio
async def test_routing_static_analysis_findings(tmp_path: Path) -> None:
    document = {
        "routing": {
            "rules": [
                {"type": "field", "ip": ["0.0.0.0/0"], "outboundTag": "direct"},
                {"type": "field", "domain": ["example.com"], "outboundTag": "missing"},
                {"type": "field", "domain": ["example.com"], "outboundTag": "missing"},
                {"type": "field", "domain": ["example.net"], "balancerTag": "missing-balancer"},
                {"type": "field", "ip": ["192.0.2.0/24"], "outboundTag": "block"},
                {"type": "field", "ip": ["192.0.2.128/25"], "outboundTag": "proxy"},
            ],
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

    report = await inspect_input(
        json.dumps(document),
        profile_name="generic",
        output=tmp_path / "report.md",
        output_format="markdown",
        config=AppConfig(),
    )

    titles = [finding.title for finding in report.findings]
    assert "Duplicate routing rule" in titles
    assert "Missing outbound tag" in titles
    assert "Missing balancer tag" in titles
    assert "Broad rule before specific rule" in titles
    assert "Overlapping IP routing rules" in titles
    assert "Rule targets direct" in titles
    assert "Rule targets block" in titles
    assert "Rule targets proxy" in titles
    markdown = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "Static Routing and Analysis Findings" in markdown


@pytest.mark.asyncio
async def test_routing_analysis_does_not_treat_different_domains_as_duplicates(
    tmp_path: Path,
) -> None:
    document = {
        "routing": {
            "rules": [
                {"type": "field", "domain": ["regexp:.*example"], "outboundTag": "proxy"},
                {"type": "field", "domain": ["domain:example.com"], "outboundTag": "proxy"},
            ]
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
            }
        ],
    }

    report = await inspect_input(
        json.dumps(document),
        profile_name="generic",
        output=tmp_path / "report.md",
        output_format="markdown",
        config=AppConfig(),
    )

    assert "Duplicate routing rule" not in [finding.title for finding in report.findings]
