from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import dns.exception
import dns.rcode
import dns.resolver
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


def test_dns_deduplicates_identical_queries_within_run(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, str, str]] = []

    def fake_query(
        hostname: str,
        record_type: str,
        resolver_spec: str,
        *,
        timeout: float,
    ) -> DnsRecordSet:
        calls.append((hostname, record_type, resolver_spec))
        return DnsRecordSet(
            hostname=hostname,
            record_type=record_type,
            resolver=resolver_spec,
            answers=["192.0.2.1"],
        )

    monkeypatch.setattr(dns_enricher, "_query", fake_query)

    result = dns_enricher.inspect_hosts_dns(
        ["Example.COM", "example.com."],
        resolver_specs=["system"],
    )

    assert result[0].hostname == "Example.COM"
    assert result[1].hostname == "example.com."
    assert len(calls) == len(dns_enricher.DEFAULT_RECORD_TYPES)


def test_dns_idna_ipv4_ipv6_and_trailing_dot_normalization() -> None:
    assert dns_enricher._normalize_hostname("münich.example.") == "xn--mnich-kva.example."
    assert dns_enricher._record_types_for_host("192.0.2.10") == ("PTR",)
    assert dns_enricher._record_types_for_host("2001:db8::1") == ("PTR",)
    assert dns_enricher._query_name("192.0.2.10", "PTR").endswith("in-addr.arpa.")


class _FakeRrset:
    def __init__(self, ttl: int) -> None:
        self.ttl = ttl


class _FakeResponse:
    def __init__(self, rcode: int) -> None:
        self._rcode = rcode

    def rcode(self) -> int:
        return self._rcode


class _FakeAnswer:
    def __init__(
        self,
        answers: list[str],
        *,
        ttl: int | None = 60,
        rcode: int = dns.rcode.NOERROR,
    ) -> None:
        self._answers = answers
        self.rrset = _FakeRrset(ttl) if ttl is not None else None
        self.response = _FakeResponse(rcode)

    def __iter__(self) -> object:
        return iter(self._answers)


@pytest.mark.parametrize(
    ("record_type", "answers"),
    [
        ("A", ["192.0.2.1", "192.0.2.2"]),
        ("AAAA", ["2001:db8::1"]),
        ("CNAME", ["target.example."]),
        ("NS", ["ns1.example."]),
        ("SOA", ["ns1.example. hostmaster.example. 1 2 3 4 5"]),
        ("MX", ["10 mail.example."]),
        ("TXT", ['"v=spf1 -all"']),
        ("CAA", ['0 issue "letsencrypt.org"']),
    ],
)
def test_dns_query_success_record_types(
    monkeypatch: pytest.MonkeyPatch,
    record_type: str,
    answers: list[str],
) -> None:
    class FakeResolver:
        def resolve(self, query_name: str, query_type: str, *, raise_on_no_answer: bool) -> object:
            assert query_name == "example.com"
            assert query_type == record_type
            assert raise_on_no_answer is False
            return _FakeAnswer(answers, ttl=123)

    monkeypatch.setattr(dns_enricher, "_resolver", lambda spec, timeout: FakeResolver())

    record = dns_enricher._query("example.com", record_type, "system", timeout=1.0)

    assert record.answers == answers
    assert record.ttl == 123
    assert record.response_code == "NOERROR"
    assert record.status == "success"


def test_dns_query_noerror_empty_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeResolver:
        def resolve(self, query_name: str, query_type: str, *, raise_on_no_answer: bool) -> object:
            return _FakeAnswer([], ttl=None, rcode=dns.rcode.NOERROR)

    monkeypatch.setattr(dns_enricher, "_resolver", lambda spec, timeout: FakeResolver())

    record = dns_enricher._query("example.com", "TXT", "system", timeout=1.0)

    assert record.status == "no_answer"
    assert record.error is None
    assert record.response_code == "NOERROR"


@pytest.mark.parametrize(
    ("exception", "response_code", "status"),
    [
        (dns.resolver.NXDOMAIN(), "NXDOMAIN", "error"),
        (dns.resolver.NoAnswer(), "NOERROR", "no_answer"),
        (dns.resolver.NoNameservers(), "SERVFAIL", "error"),
        (dns.exception.Timeout(), "TIMEOUT", "error"),
    ],
)
def test_dns_query_error_statuses(
    monkeypatch: pytest.MonkeyPatch,
    exception: Exception,
    response_code: str,
    status: str,
) -> None:
    class FakeResolver:
        def resolve(self, query_name: str, query_type: str, *, raise_on_no_answer: bool) -> object:
            raise exception

    monkeypatch.setattr(dns_enricher, "_resolver", lambda spec, timeout: FakeResolver())

    record = dns_enricher._query("example.com", "A", "system", timeout=1.0)

    assert record.response_code == response_code
    assert record.status == status
    assert record.error == exception.__class__.__name__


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
        **kwargs: object,
    ) -> list[DnsEnrichment]:
        assert resolver_specs == ["1.1.1.1"]
        assert compare_resolvers is False
        assert kwargs["cache"] is not None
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
