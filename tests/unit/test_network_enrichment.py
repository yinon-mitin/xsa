from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from xray_subscription_analyzer.config import AppConfig
from xray_subscription_analyzer.enrichers import network
from xray_subscription_analyzer.models import (
    AsnResult,
    EndpointInfrastructure,
    GeoIpResult,
    RegistryResult,
)
from xray_subscription_analyzer.pipeline import inspect_input


def test_parse_rdap_result_redacts_personal_contact_details() -> None:
    result = network.parse_rdap_result(
        {
            "handle": "NET-EXAMPLE",
            "name": "Example Network",
            "type": "ALLOCATED",
            "startAddress": "203.0.113.0",
            "endAddress": "203.0.113.255",
            "country": "ZZ",
            "status": ["active"],
            "port43": "whois.arin.net",
            "cidr0_cidrs": [{"v4prefix": "203.0.113.0", "length": 24}],
            "events": [
                {"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
                {"eventAction": "last changed", "eventDate": "2021-01-01T00:00:00Z"},
            ],
            "entities": [
                {
                    "roles": ["registrant"],
                    "vcardArray": ["vcard", [["fn", {}, "text", "Example Org"]]],
                },
                {
                    "roles": ["abuse"],
                    "vcardArray": ["vcard", [["fn", {}, "text", "Abuse Team"]]],
                },
            ],
            "notices": [{"description": ["Registry notice"]}],
        },
        query="203.0.113.1",
        ip="203.0.113.1",
        provider="test-rdap",
        retrieved_at=datetime.now(UTC),
        raw_response_sha256="abc",
        source_url_identifier="rdap.example",
    )

    assert result.network_handle == "NET-EXAMPLE"
    assert result.cidr == "203.0.113.0/24"
    assert result.rir == "WHOIS"
    assert result.organization == "Example Org"
    assert result.abuse_contact_organization == "Abuse Team"
    assert result.registration_date == "2020-01-01T00:00:00Z"
    dumped = result.model_dump(mode="json")
    assert "email" not in json.dumps(dumped).lower()


def test_parse_team_cymru_asn() -> None:
    result = network.parse_team_cymru_asn(
        "8.8.8.8",
        ["15169 | 8.8.8.0/24 | US | arin | 2023-01-01"],
        retrieved_at=datetime.now(UTC),
        provider="team-cymru-dns",
    )

    assert result.asn == 15169
    assert result.announced_prefix == "8.8.8.0/24"
    assert result.registration_country == "US"
    assert result.confidence == "medium"


def test_public_ip_filter_excludes_private_and_reserved() -> None:
    assert network.is_public_ip("8.8.8.8") is True
    assert network.is_public_ip("192.168.1.1") is False
    assert network.is_public_ip("203.0.113.1") is False
    assert network.is_public_ip("2001:db8::1") is False


@pytest.mark.asyncio
async def test_local_maxmind_geoip_provider_parses_and_closes_readers(tmp_path: Path) -> None:
    city_path = tmp_path / "GeoLite2-City.mmdb"
    asn_path = tmp_path / "GeoLite2-ASN.mmdb"
    city_path.write_bytes(b"city")
    asn_path.write_bytes(b"asn")
    closed: list[str] = []

    class Metadata:
        build_epoch = 123456

    class Reader:
        def __init__(self, path: Path) -> None:
            self.path = path

        def get(self, _ip: str) -> dict[str, object]:
            if self.path == city_path:
                return {
                    "country": {"iso_code": "US", "names": {"en": "United States"}},
                    "registered_country": {
                        "iso_code": "US",
                        "names": {"en": "United States"},
                    },
                    "subdivisions": [{"names": {"en": "California"}}],
                    "city": {"names": {"en": "Mountain View"}},
                    "postal": {"code": "94043"},
                    "location": {
                        "time_zone": "America/Los_Angeles",
                        "latitude": 37.4,
                        "longitude": -122.1,
                        "accuracy_radius": 20,
                    },
                }
            return {
                "autonomous_system_number": 15169,
                "autonomous_system_organization": "Example ASN Org",
            }

        def metadata(self) -> Metadata:
            return Metadata()

        def close(self) -> None:
            closed.append(self.path.name)

    provider = network.LocalMaxMindGeoIpProvider(
        city_database=city_path,
        asn_database=asn_path,
        reader_factory=Reader,
    )

    result = await provider.lookup_ip("8.8.8.8")

    assert result.country_code == "US"
    assert result.registered_country_code == "US"
    assert result.city == "Mountain View"
    assert result.timezone == "America/Los_Angeles"
    assert result.asn == 15169
    assert result.as_name == "Example ASN Org"
    assert result.database_version == "123456"
    assert result.confidence == "medium"
    assert sorted(closed) == ["GeoLite2-ASN.mmdb", "GeoLite2-City.mmdb"]


@pytest.mark.asyncio
async def test_local_maxmind_geoip_provider_reports_missing_database(tmp_path: Path) -> None:
    provider = network.LocalMaxMindGeoIpProvider(
        city_database=tmp_path / "missing.mmdb",
        asn_database=None,
    )

    result = await provider.lookup_ip("8.8.8.8")

    assert result.error == "GeoIP city database not found."
    assert result.confidence == "low"


@pytest.mark.asyncio
async def test_network_enrichment_uses_cache_and_preserves_conflicts(tmp_path: Path) -> None:
    class RegistryProvider:
        name = "registry-test"
        calls = 0

        async def lookup_ip(self, ip: str) -> RegistryResult:
            self.calls += 1
            return RegistryResult(
                query=ip,
                ip=ip,
                provider=self.name,
                retrieved_at=datetime.now(UTC),
                registration_country="US",
            )

    class AsnProvider:
        name = "asn-test"
        calls = 0

        async def lookup_ip(self, ip: str) -> AsnResult:
            self.calls += 1
            return AsnResult(
                ip=ip,
                asn=64500,
                provider=self.name,
                retrieved_at=datetime.now(UTC),
                registration_country="DE",
                confidence="medium",
            )

    cache = network.EnrichmentCache(tmp_path / "cache.sqlite3")
    registry = RegistryProvider()
    asn = AsnProvider()
    config = AppConfig()
    first_registry = await network._cached_registry(
        "8.8.8.8",
        provider=registry,
        cache=cache,
        config=config,
        no_cache=False,
        refresh_cache=False,
        allow_stale_cache=False,
    )
    second_registry = await network._cached_registry(
        "8.8.8.8",
        provider=registry,
        cache=cache,
        config=config,
        no_cache=False,
        refresh_cache=False,
        allow_stale_cache=False,
    )
    asn_result = await network._cached_asn(
        "8.8.8.8",
        provider=asn,
        cache=cache,
        config=config,
        no_cache=False,
        refresh_cache=False,
        allow_stale_cache=False,
    )

    assert registry.calls == 1
    assert first_registry == second_registry
    conflicts = network._conflicts([first_registry], [asn_result])
    assert conflicts[0].field == "registration_country"


@pytest.mark.asyncio
async def test_inspect_network_enrichment_renders_report(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fake_enrich_report_network(
        *args: object, **kwargs: object
    ) -> list[EndpointInfrastructure]:
        return [
            EndpointInfrastructure(
                endpoint="edge.example.com",
                ip="8.8.8.8",
                registry=[
                    RegistryResult(
                        query="8.8.8.8",
                        ip="8.8.8.8",
                        provider="test-rdap",
                        retrieved_at=datetime.now(UTC),
                        registration_country="US",
                    )
                ],
                asn=[
                    AsnResult(
                        ip="8.8.8.8",
                        asn=15169,
                        provider="test-asn",
                        retrieved_at=datetime.now(UTC),
                        confidence="medium",
                    )
                ],
                geoip=[
                    GeoIpResult(
                        ip="8.8.8.8",
                        provider="test-geo",
                        retrieved_at=datetime.now(UTC),
                        country="United States",
                        confidence="low",
                    )
                ],
            )
        ]

    monkeypatch.setattr(
        "xray_subscription_analyzer.pipeline.enrich_report_network",
        fake_enrich_report_network,
    )
    payload = (
        "vless://11111111-1111-4111-8111-111111111111@edge.example.com:443"
        "?type=tcp&security=reality&encryption=none#Example"
    )
    markdown_path = tmp_path / "network.md"
    json_path = tmp_path / "network.json"

    await inspect_input(
        payload,
        profile_name="generic",
        output=markdown_path,
        output_format="markdown",
        config=AppConfig(),
        enrich_network=True,
    )
    await inspect_input(
        payload,
        profile_name="generic",
        output=json_path,
        output_format="json",
        config=AppConfig(),
        enrich_network=True,
    )

    assert "## Endpoint Infrastructure" in markdown_path.read_text()
    data = json.loads(json_path.read_text())
    assert data["endpoint_infrastructure"][0]["asn"][0]["asn"] == 15169
