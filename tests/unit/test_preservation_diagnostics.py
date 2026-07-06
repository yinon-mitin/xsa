from __future__ import annotations

import json
from pathlib import Path

import pytest

from xray_subscription_analyzer.analyzers.preservation import has_dropped_fields
from xray_subscription_analyzer.config import AppConfig
from xray_subscription_analyzer.models import FieldPreservationRecord, PreservationStatus
from xray_subscription_analyzer.pipeline import inspect_input


@pytest.mark.asyncio
async def test_field_preservation_diagnostics_all_statuses(tmp_path: Path) -> None:
    document = {
        "dns": {
            "servers": ["1.1.1.1", "8.8.8.8"],
            "hosts": {"domain:example.test": "127.0.0.1"},
        },
        "routing": {
            "rules": [
                {"type": "field", "domain": ["example.test"], "outboundTag": "proxy"},
                {"type": "field", "ip": ["192.0.2.0/24"], "outboundTag": "direct"},
            ]
        },
        "outbounds": [
            {
                "protocol": "vless",
                "tag": "proxy",
                "sendThrough": "",
                "settings": {
                    "vnext": [
                        {
                            "address": "edge.example.com",
                            "port": 443,
                            "users": [{"id": "secret-id", "encryption": "none", "flow": ""}],
                        }
                    ]
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "reality",
                    "realitySettings": {"publicKey": "secret-key", "shortId": "abcd"},
                    "sockopt": {"tcpNoDelay": False, "mark": 0, "fragment": {}},
                    "xhttpSettings": {
                        "mode": "auto",
                        "extra": '{"xmux":{"maxConnections":0},"range":"32-64"}',
                    },
                    "futureStream": [],
                },
                "mux": {"enabled": False, "concurrency": 0, "futureMux": {}},
                "futureOutbound": {},
            },
            {"protocol": "loopback", "tag": "internal"},
            {"protocol": "unknown-protocol", "tag": "unsupported"},
        ],
        "futureRoot": [],
    }

    report = await inspect_input(
        json.dumps(document),
        profile_name="generic",
        output=tmp_path / "report.md",
        output_format="markdown",
        config=AppConfig(),
        debug_fields=True,
        strict_preservation=True,
    )

    statuses = {record.status for record in report.field_diagnostics}
    assert PreservationStatus.PRESERVED in statuses
    assert PreservationStatus.TRANSFORMED in statuses
    assert PreservationStatus.REDACTED in statuses
    assert PreservationStatus.UNSUPPORTED in statuses
    assert any(record.note == "Explicit false preserved." for record in report.field_diagnostics)
    assert any(record.note == "Explicit zero preserved." for record in report.field_diagnostics)
    assert any(
        record.note == "Explicit empty string preserved." for record in report.field_diagnostics
    )
    assert any(
        record.note == "Explicit empty object preserved." for record in report.field_diagnostics
    )
    assert any(
        record.note == "Explicit empty array preserved." for record in report.field_diagnostics
    )
    assert any(
        record.note == "String range preserved without numeric coercion."
        for record in report.field_diagnostics
    )
    assert any(record.note == "DNS server order preserved." for record in report.field_diagnostics)
    assert any(
        record.note == "Routing rule order preserved." for record in report.field_diagnostics
    )
    assert any(record.source_value_type == "integer" for record in report.field_diagnostics)
    assert any(record.source_value_type == "string" for record in report.field_diagnostics)
    assert any(
        record.redaction_reason == "credential or identity-bearing field"
        for record in report.field_diagnostics
    )
    assert not has_dropped_fields(report.field_diagnostics)
    assert report.field_coverage_summary.total_source_fields == len(report.field_diagnostics)
    assert report.field_coverage_summary.dropped == 0
    assert report.field_coverage_summary.coverage_percentage == 100.0
    xhttp = report.configurations[0].stream_settings.xhttp_settings
    assert xhttp is not None
    assert xhttp["extra"]["decoded"]["xmux"]["maxConnections"] == 0
    assert xhttp["extra"]["decoded"]["range"] == "32-64"


def test_has_dropped_fields_detects_dropped_status() -> None:
    records = [
        FieldPreservationRecord(
            source_pointer="/dropped",
            status=PreservationStatus.DROPPED,
        )
    ]

    assert has_dropped_fields(records)
