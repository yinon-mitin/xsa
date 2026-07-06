from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from xray_subscription_analyzer.cli import app
from xray_subscription_analyzer.config import AppConfig
from xray_subscription_analyzer.enrichers import dns as dns_enricher
from xray_subscription_analyzer.models import DnsEnrichment, DnsRecordSet
from xray_subscription_analyzer.pipeline import inspect_input

runner = CliRunner()


def test_inspect_hosts_dns_preserves_resolver_disagreement(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_query(
        hostname: str,
        record_type: str,
        resolver_spec: str,
        *,
        timeout: float,
    ) -> DnsRecordSet:
        return DnsRecordSet(
            hostname=hostname,
            record_type=record_type,
            resolver=resolver_spec,
            answers=[f"{resolver_spec}-{record_type}"],
            ttl=60,
            response_code="NOERROR",
            query_duration_ms=timeout,
        )

    monkeypatch.setattr(dns_enricher, "_query", fake_query)

    result = dns_enricher.inspect_hosts_dns(
        ["example.com"],
        resolver_specs=["1.1.1.1", "8.8.8.8"],
    )

    a_records = [record for record in result[0].records if record.record_type == "A"]
    assert [record.resolver for record in a_records] == ["1.1.1.1", "8.8.8.8"]
    assert a_records[0].answers != a_records[1].answers


@pytest.mark.asyncio
async def test_inspect_dns_enrichment_renders_json_and_markdown(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_enrich_report_dns(
        report: object,
        *,
        resolver_specs: list[str],
        compare_resolvers: bool,
        timeout: float,
    ) -> list[DnsEnrichment]:
        assert resolver_specs == ["1.1.1.1"]
        assert compare_resolvers is False
        return [
            DnsEnrichment(
                hostname="edge.example.com",
                records=[
                    DnsRecordSet(
                        hostname="edge.example.com",
                        record_type="A",
                        resolver="1.1.1.1",
                        answers=["192.0.2.10"],
                        ttl=300,
                        response_code="NOERROR",
                    )
                ],
            )
        ]

    monkeypatch.setattr(
        "xray_subscription_analyzer.pipeline.enrich_report_dns",
        fake_enrich_report_dns,
    )
    payload = (
        "vless://11111111-1111-4111-8111-111111111111@edge.example.com:443"
        "?type=tcp&security=reality&encryption=none#Example"
    )
    markdown_path = tmp_path / "dns.md"
    json_path = tmp_path / "dns.json"

    await inspect_input(
        payload,
        profile_name="generic",
        output=markdown_path,
        output_format="markdown",
        config=AppConfig(),
        enrich_dns=True,
        dns_resolvers=["1.1.1.1"],
    )
    await inspect_input(
        payload,
        profile_name="generic",
        output=json_path,
        output_format="json",
        config=AppConfig(),
        enrich_dns=True,
        dns_resolvers=["1.1.1.1"],
    )

    markdown = markdown_path.read_text()
    data = json.loads(json_path.read_text())
    assert "### DNS Enrichment" in markdown
    assert data["dns_enrichment"][0]["records"][0]["answers"] == ["192.0.2.10"]


def test_cli_passes_enrich_dns_to_single_inspect(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    captured: dict[str, object] = {}

    async def fake_inspect_input(*args: object, **kwargs: object) -> object:
        captured.update(kwargs)

        return SimpleNamespace(field_diagnostics=[], configurations=[])

    monkeypatch.setattr("xray_subscription_analyzer.cli.inspect_input", fake_inspect_input)

    result = runner.invoke(
        app,
        [
            "inspect",
            "vless://11111111-1111-4111-8111-111111111111@edge.example.com:443",
            "--enrich-dns",
            "--dns-resolver",
            "1.1.1.1",
            "--output",
            str(tmp_path / "report.md"),
        ],
    )

    assert result.exit_code == 0
    assert captured["enrich_dns"] is True
    assert captured["dns_resolvers"] == ["1.1.1.1"]
