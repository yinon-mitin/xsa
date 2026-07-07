"""Passive endpoint infrastructure enrichment providers."""

from __future__ import annotations

import hashlib
import ipaddress
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urljoin

import dns.exception
import dns.resolver
import httpx

from xray_subscription_analyzer.config import AppConfig
from xray_subscription_analyzer.enrichers.dns import inspect_hosts_dns
from xray_subscription_analyzer.errors import FetchError
from xray_subscription_analyzer.models import (
    AsnResult,
    DnsEnrichment,
    EndpointInfrastructure,
    GeoIpResult,
    InspectReport,
    ProviderConflict,
    RegistryResult,
)
from xray_subscription_analyzer.security.ssrf import validate_subscription_url
from xray_subscription_analyzer.storage.cache import EnrichmentCache


class RegistryProvider(Protocol):
    """RDAP/registry provider interface."""

    name: str

    async def lookup_ip(self, ip: str) -> RegistryResult:
        """Lookup public IP registry data."""

    async def lookup_domain(self, domain: str) -> RegistryResult:
        """Lookup public domain registry data."""


class AsnProvider(Protocol):
    """ASN/BGP provider interface."""

    name: str

    async def lookup_ip(self, ip: str) -> AsnResult:
        """Lookup public IP ASN data."""


class GeoIpProvider(Protocol):
    """Approximate GeoIP provider interface."""

    name: str

    async def lookup_ip(self, ip: str) -> GeoIpResult:
        """Lookup approximate IP geolocation."""


class HttpRdapProvider:
    """RDAP provider using the rdap.org bootstrap service."""

    name = "rdap-bootstrap"

    def __init__(self, *, timeout: float, max_response_bytes: int) -> None:
        self.timeout = timeout
        self.max_response_bytes = max_response_bytes

    async def lookup_ip(self, ip: str) -> RegistryResult:
        return await self._lookup(f"https://rdap.org/ip/{ip}", query=ip, ip=ip)

    async def lookup_domain(self, domain: str) -> RegistryResult:
        return await self._lookup(f"https://rdap.org/domain/{domain}", query=domain, domain=domain)

    async def _lookup(
        self,
        url: str,
        *,
        query: str,
        ip: str | None = None,
        domain: str | None = None,
    ) -> RegistryResult:
        retrieved_at = datetime.now(UTC)
        try:
            validate_subscription_url(url)
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(self.timeout),
                follow_redirects=False,
            ) as client:
                response = await client.get(url, headers={"Accept": "application/rdap+json"})
                if response.is_redirect:
                    location = response.headers.get("location")
                    if not location:
                        raise FetchError("RDAP redirect without Location.")
                    redirect_url = urljoin(url, location)
                    validate_subscription_url(redirect_url)
                    response = await client.get(
                        redirect_url,
                        headers={"Accept": "application/rdap+json"},
                    )
                if len(response.content) > self.max_response_bytes:
                    raise FetchError("RDAP response exceeded configured size limit.")
                response.raise_for_status()
                data = response.json()
        except (httpx.HTTPError, ValueError, FetchError) as exc:
            return RegistryResult(
                query=query,
                ip=ip,
                domain=domain,
                provider=self.name,
                retrieved_at=retrieved_at,
                error=exc.__class__.__name__,
            )
        return parse_rdap_result(
            data,
            query=query,
            provider=self.name,
            retrieved_at=retrieved_at,
            raw_response_sha256=hashlib.sha256(response.content).hexdigest(),
            source_url_identifier=response.url.host,
            ip=ip,
            domain=domain,
        )


class TeamCymruAsnProvider:
    """Structured DNS-based ASN provider."""

    name = "team-cymru-dns"

    async def lookup_ip(self, ip: str) -> AsnResult:
        retrieved_at = datetime.now(UTC)
        try:
            address = ipaddress.ip_address(ip)
            if isinstance(address, ipaddress.IPv4Address):
                query = ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
            else:
                nibbles = address.exploded.replace(":", "")
                query = ".".join(reversed(nibbles)) + ".origin6.asn.cymru.com"
            answer = dns.resolver.resolve(query, "TXT", raise_on_no_answer=False)
            texts = [item.to_text().strip('"') for item in answer]
            return parse_team_cymru_asn(ip, texts, retrieved_at=retrieved_at, provider=self.name)
        except (dns.exception.DNSException, OSError, ValueError) as exc:
            return AsnResult(
                ip=ip,
                provider=self.name,
                retrieved_at=retrieved_at,
                confidence="low",
                error=exc.__class__.__name__,
            )


class UnavailableGeoIpProvider:
    """GeoIP provider used when no local database is configured."""

    name = "unavailable-local-geoip"

    async def lookup_ip(self, ip: str) -> GeoIpResult:
        return GeoIpResult(
            ip=ip,
            provider=self.name,
            retrieved_at=datetime.now(UTC),
            confidence="low",
            error="No local GeoIP database configured.",
        )


class LocalMaxMindGeoIpProvider:
    """Local MaxMind-compatible GeoIP provider.

    The optional ``maxminddb`` package and database files are never downloaded
    automatically. Readers are opened per lookup and closed explicitly.
    """

    name = "maxmind-local"

    def __init__(
        self,
        *,
        city_database: Path | None,
        asn_database: Path | None,
        reader_factory: Callable[[Path], Any] | None = None,
    ) -> None:
        self.city_database = city_database
        self.asn_database = asn_database
        self._reader_factory = reader_factory

    async def lookup_ip(self, ip: str) -> GeoIpResult:
        retrieved_at = datetime.now(UTC)
        if not self.city_database and not self.asn_database:
            return GeoIpResult(
                ip=ip,
                provider=self.name,
                retrieved_at=retrieved_at,
                confidence="low",
                error="No local GeoIP database configured.",
            )
        if self.city_database and not self.city_database.is_file():
            return GeoIpResult(
                ip=ip,
                provider=self.name,
                retrieved_at=retrieved_at,
                confidence="low",
                error="GeoIP city database not found.",
            )
        if self.asn_database and not self.asn_database.is_file():
            return GeoIpResult(
                ip=ip,
                provider=self.name,
                retrieved_at=retrieved_at,
                confidence="low",
                error="GeoIP ASN database not found.",
            )
        try:
            city_data, city_version = self._lookup_database(self.city_database, ip)
            asn_data, asn_version = self._lookup_database(self.asn_database, ip)
        except (OSError, ValueError, ImportError) as exc:
            return GeoIpResult(
                ip=ip,
                provider=self.name,
                retrieved_at=retrieved_at,
                confidence="low",
                error=exc.__class__.__name__,
            )
        return _parse_maxmind_geoip(
            ip,
            city_data=city_data,
            asn_data=asn_data,
            database_version=city_version or asn_version,
            provider=self.name,
            retrieved_at=retrieved_at,
        )

    def _lookup_database(self, path: Path | None, ip: str) -> tuple[dict[str, Any], str | None]:
        if path is None:
            return {}, None
        reader = self._open_reader(path)
        try:
            data = reader.get(ip) or {}
            metadata = reader.metadata() if hasattr(reader, "metadata") else None
            build_epoch = getattr(metadata, "build_epoch", None)
            return data if isinstance(data, dict) else {}, str(build_epoch) if build_epoch else None
        finally:
            close = getattr(reader, "close", None)
            if callable(close):
                close()

    def _open_reader(self, path: Path) -> Any:
        if self._reader_factory is not None:
            return self._reader_factory(path)
        try:
            import maxminddb  # type: ignore[import-not-found]
        except ImportError as exc:
            raise ImportError("Install optional dependency 'maxminddb' for local GeoIP.") from exc
        return maxminddb.open_database(path)


async def enrich_report_network(
    report: InspectReport,
    *,
    config: AppConfig,
    cache: EnrichmentCache | None,
    no_cache: bool,
    refresh_cache: bool,
    allow_stale_cache: bool,
) -> list[EndpointInfrastructure]:
    """Enrich public endpoint IPs from an inspect report."""

    registry_provider = HttpRdapProvider(
        timeout=config.limits.request_timeout_seconds,
        max_response_bytes=config.limits.max_response_bytes,
    )
    asn_provider = TeamCymruAsnProvider()
    geoip_provider = _geoip_provider(config)
    resolved = _endpoint_ips(report)
    results: list[EndpointInfrastructure] = []
    for endpoint, ips in resolved.items():
        for ip in ips:
            if not is_public_ip(ip):
                continue
            reverse = inspect_hosts_dns(
                [ip],
                resolver_specs=["system"],
                cache=cache,
                no_cache=no_cache,
                refresh_cache=refresh_cache,
                allow_stale_cache=allow_stale_cache,
                negative_ttl_seconds=config.cache.dns_negative_ttl_seconds,
            )[0].records
            registry = await _cached_registry(
                ip,
                provider=registry_provider,
                cache=cache,
                config=config,
                no_cache=no_cache,
                refresh_cache=refresh_cache,
                allow_stale_cache=allow_stale_cache,
            )
            asn = await _cached_asn(
                ip,
                provider=asn_provider,
                cache=cache,
                config=config,
                no_cache=no_cache,
                refresh_cache=refresh_cache,
                allow_stale_cache=allow_stale_cache,
            )
            geoip = await _cached_geoip(
                ip,
                provider=geoip_provider,
                cache=cache,
                config=config,
                no_cache=no_cache,
                refresh_cache=refresh_cache,
                allow_stale_cache=allow_stale_cache,
            )
            results.append(
                EndpointInfrastructure(
                    endpoint=endpoint,
                    ip=ip,
                    reverse_dns=reverse,
                    registry=[registry],
                    asn=[asn],
                    geoip=[geoip],
                    provider_conflicts=_conflicts([registry], [asn]),
                )
            )
    return results


async def inspect_ip_network(
    ip: str,
    *,
    config: AppConfig,
    cache: EnrichmentCache | None,
    no_cache: bool,
    refresh_cache: bool,
    allow_stale_cache: bool,
) -> EndpointInfrastructure:
    """Inspect one public IP address."""

    fake_report = InspectReport.model_construct()
    result = await enrich_report_network(
        fake_report,
        config=config,
        cache=cache,
        no_cache=no_cache,
        refresh_cache=refresh_cache,
        allow_stale_cache=allow_stale_cache,
    )
    if result:
        return result[0]
    if not is_public_ip(ip):
        return EndpointInfrastructure(endpoint=ip, ip=ip)
    registry = await _cached_registry(
        ip,
        provider=HttpRdapProvider(
            timeout=config.limits.request_timeout_seconds,
            max_response_bytes=config.limits.max_response_bytes,
        ),
        cache=cache,
        config=config,
        no_cache=no_cache,
        refresh_cache=refresh_cache,
        allow_stale_cache=allow_stale_cache,
    )
    asn = await _cached_asn(
        ip,
        provider=TeamCymruAsnProvider(),
        cache=cache,
        config=config,
        no_cache=no_cache,
        refresh_cache=refresh_cache,
        allow_stale_cache=allow_stale_cache,
    )
    geoip = await _cached_geoip(
        ip,
        provider=_geoip_provider(config),
        cache=cache,
        config=config,
        no_cache=no_cache,
        refresh_cache=refresh_cache,
        allow_stale_cache=allow_stale_cache,
    )
    reverse = inspect_hosts_dns(
        [ip],
        resolver_specs=["system"],
        cache=cache,
        no_cache=no_cache,
        refresh_cache=refresh_cache,
        allow_stale_cache=allow_stale_cache,
        negative_ttl_seconds=config.cache.dns_negative_ttl_seconds,
    )[0].records
    return EndpointInfrastructure(
        endpoint=ip,
        ip=ip,
        reverse_dns=reverse,
        registry=[registry],
        asn=[asn],
        geoip=[geoip],
        provider_conflicts=_conflicts([registry], [asn]),
    )


def parse_rdap_result(
    data: dict[str, Any],
    *,
    query: str,
    provider: str,
    retrieved_at: datetime,
    raw_response_sha256: str | None,
    source_url_identifier: str | None,
    ip: str | None = None,
    domain: str | None = None,
) -> RegistryResult:
    """Parse a sanitized subset of RDAP data."""

    raw_events = data.get("events")
    raw_notices = data.get("notices")
    events: list[Any] = raw_events if isinstance(raw_events, list) else []
    notices: list[Any] = raw_notices if isinstance(raw_notices, list) else []
    return RegistryResult(
        query=query,
        ip=ip,
        domain=domain,
        provider=provider,
        retrieved_at=retrieved_at,
        network_start=_string(data.get("startAddress")),
        network_end=_string(data.get("endAddress")),
        cidr=_cidr(data),
        network_handle=_string(data.get("handle")),
        network_name=_string(data.get("name")),
        network_type=_string(data.get("type")),
        status=[str(item) for item in data.get("status", []) if isinstance(item, str)]
        if isinstance(data.get("status"), list)
        else [],
        rir=_rir(data),
        registration_country=_string(data.get("country")),
        organization=_entity_org(data),
        parent_network=_string(data.get("parentHandle")),
        registration_date=_event_date(events, "registration"),
        last_changed_date=_event_date(events, "last changed"),
        remarks=_remarks(notices),
        abuse_contact_organization=_abuse_org(data),
        source_url_identifier=source_url_identifier,
        raw_response_sha256=raw_response_sha256,
    )


def parse_team_cymru_asn(
    ip: str,
    rows: list[str],
    *,
    retrieved_at: datetime,
    provider: str,
) -> AsnResult:
    """Parse Team Cymru DNS TXT answer rows."""

    if not rows:
        return AsnResult(ip=ip, provider=provider, retrieved_at=retrieved_at, error="NoAnswer")
    parts = [part.strip() for part in rows[0].split("|")]
    asn = int(parts[0]) if parts and parts[0].isdigit() else None
    return AsnResult(
        ip=ip,
        asn=asn,
        announced_prefix=parts[1] if len(parts) > 1 else None,
        registration_country=parts[2] if len(parts) > 2 else None,
        rir=parts[3] if len(parts) > 3 else None,
        provider=provider,
        retrieved_at=retrieved_at,
        confidence="medium" if asn else "low",
        evidence=rows,
    )


def _parse_maxmind_geoip(
    ip: str,
    *,
    city_data: dict[str, Any],
    asn_data: dict[str, Any],
    database_version: str | None,
    provider: str,
    retrieved_at: datetime,
) -> GeoIpResult:
    country = _nested_name(city_data, "country")
    registered_country = _nested_name(city_data, "registered_country")
    subdivisions = city_data.get("subdivisions")
    region = None
    if isinstance(subdivisions, list) and subdivisions and isinstance(subdivisions[0], dict):
        region = _name_from_record(subdivisions[0])
    location = city_data.get("location") if isinstance(city_data.get("location"), dict) else {}
    postal = city_data.get("postal") if isinstance(city_data.get("postal"), dict) else {}
    city = _nested_name(city_data, "city")
    asn = asn_data.get("autonomous_system_number")
    return GeoIpResult(
        ip=ip,
        country=country,
        country_code=_nested_code(city_data, "country"),
        registered_country=registered_country,
        registered_country_code=_nested_code(city_data, "registered_country"),
        region=region,
        city=city,
        postal_code=_string(postal.get("code")) if isinstance(postal, dict) else None,
        timezone=_string(location.get("time_zone")) if isinstance(location, dict) else None,
        latitude=_float(location.get("latitude")) if isinstance(location, dict) else None,
        longitude=_float(location.get("longitude")) if isinstance(location, dict) else None,
        accuracy_radius_km=_float(location.get("accuracy_radius"))
        if isinstance(location, dict)
        else None,
        asn=asn if isinstance(asn, int) else None,
        as_name=_string(asn_data.get("autonomous_system_organization")),
        provider=provider,
        database_version=database_version,
        retrieved_at=retrieved_at,
        confidence="medium" if city_data or asn_data else "low",
        error=None if city_data or asn_data else "No GeoIP record found.",
    )


def _geoip_provider(config: AppConfig) -> GeoIpProvider:
    if not config.geoip.enabled:
        return UnavailableGeoIpProvider()
    return LocalMaxMindGeoIpProvider(
        city_database=config.geoip.city_database,
        asn_database=config.geoip.asn_database,
    )


def is_public_ip(value: str) -> bool:
    """Return true only for globally routable endpoint addresses."""

    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def _endpoint_ips(report: InspectReport) -> dict[str, list[str]]:
    endpoint_ips: dict[str, list[str]] = {}
    for config in getattr(report, "configurations", []):
        address = config.connection.address
        if address and is_public_ip(address):
            endpoint_ips.setdefault(address, []).append(address)
    for enrichment in getattr(report, "dns_enrichment", []):
        if not isinstance(enrichment, DnsEnrichment):
            continue
        for record in enrichment.records:
            if record.record_type in {"A", "AAAA"}:
                endpoint_ips.setdefault(enrichment.hostname, [])
                endpoint_ips[enrichment.hostname].extend(
                    answer for answer in record.answers if is_public_ip(answer)
                )
    return {key: sorted(set(values)) for key, values in endpoint_ips.items()}


async def _cached_registry(
    ip: str,
    *,
    provider: RegistryProvider,
    cache: EnrichmentCache | None,
    config: AppConfig,
    no_cache: bool,
    refresh_cache: bool,
    allow_stale_cache: bool,
) -> RegistryResult:
    cached = _cache_get(
        cache,
        provider.name,
        "ip",
        ip,
        no_cache,
        refresh_cache,
        allow_stale_cache,
    )
    if cached is not None:
        return RegistryResult.model_validate(cached)
    result = await provider.lookup_ip(ip)
    _cache_set(
        cache,
        provider.name,
        "ip",
        ip,
        result.model_dump(mode="json"),
        config.cache.rdap_ttl_seconds,
        result.error,
    )
    return result


async def _cached_asn(
    ip: str,
    *,
    provider: AsnProvider,
    cache: EnrichmentCache | None,
    config: AppConfig,
    no_cache: bool,
    refresh_cache: bool,
    allow_stale_cache: bool,
) -> AsnResult:
    cached = _cache_get(
        cache,
        provider.name,
        "ip",
        ip,
        no_cache,
        refresh_cache,
        allow_stale_cache,
    )
    if cached is not None:
        return AsnResult.model_validate(cached)
    result = await provider.lookup_ip(ip)
    _cache_set(
        cache,
        provider.name,
        "ip",
        ip,
        result.model_dump(mode="json"),
        config.cache.asn_ttl_seconds,
        result.error,
    )
    return result


async def _cached_geoip(
    ip: str,
    *,
    provider: GeoIpProvider,
    cache: EnrichmentCache | None,
    config: AppConfig,
    no_cache: bool,
    refresh_cache: bool,
    allow_stale_cache: bool,
) -> GeoIpResult:
    cached = _cache_get(
        cache,
        provider.name,
        "ip",
        ip,
        no_cache,
        refresh_cache,
        allow_stale_cache,
    )
    if cached is not None:
        return GeoIpResult.model_validate(cached)
    result = await provider.lookup_ip(ip)
    _cache_set(
        cache,
        provider.name,
        "ip",
        ip,
        result.model_dump(mode="json"),
        config.cache.geoip_ttl_seconds,
        result.error,
    )
    return result


def _cache_get(
    cache: EnrichmentCache | None,
    provider: str,
    query_type: str,
    query_value: str,
    no_cache: bool,
    refresh_cache: bool,
    allow_stale_cache: bool,
) -> dict[str, Any] | None:
    if cache is None or no_cache or refresh_cache:
        return None
    entry = cache.get(
        provider=provider,
        query_type=query_type,
        query_value=query_value,
        allow_stale=allow_stale_cache,
    )
    return entry.result if entry else None


def _cache_set(
    cache: EnrichmentCache | None,
    provider: str,
    query_type: str,
    query_value: str,
    result: dict[str, Any],
    ttl_seconds: int,
    error_class: str | None,
) -> None:
    if cache is None:
        return
    cache.set(
        provider=provider,
        query_type=query_type,
        query_value=query_value,
        result=result,
        ttl_seconds=ttl_seconds,
        source_ttl=None,
        status="error" if error_class else "success",
        error_class=error_class,
    )


def _conflicts(
    registry: list[RegistryResult],
    asn: list[AsnResult],
) -> list[ProviderConflict]:
    values: dict[str, str] = {}
    for registry_item in registry:
        if registry_item.registration_country:
            values[registry_item.provider] = registry_item.registration_country
    for asn_item in asn:
        if asn_item.registration_country:
            values[asn_item.provider] = asn_item.registration_country
    if len(set(values.values())) > 1:
        return [
            ProviderConflict(
                field="registration_country",
                values=values,
                description="Registry and ASN providers disagree on registration country.",
            )
        ]
    return []


def _cidr(data: dict[str, Any]) -> str | None:
    cidrs = data.get("cidr0_cidrs")
    if isinstance(cidrs, list) and cidrs and isinstance(cidrs[0], dict):
        v4prefix = cidrs[0].get("v4prefix")
        length = cidrs[0].get("length")
        if v4prefix is not None and length is not None:
            return f"{v4prefix}/{length}"
    return None


def _rir(data: dict[str, Any]) -> str | None:
    port43 = data.get("port43")
    if isinstance(port43, str):
        return port43.split(".", 1)[0].upper()
    return None


def _entity_org(data: dict[str, Any]) -> str | None:
    entities = data.get("entities")
    if not isinstance(entities, list):
        return None
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
            for field in vcard[1]:
                if isinstance(field, list) and field and field[0] == "fn" and len(field) > 3:
                    return _string(field[3])
    return None


def _abuse_org(data: dict[str, Any]) -> str | None:
    entities = data.get("entities")
    if not isinstance(entities, list):
        return None
    for entity in entities:
        if isinstance(entity, dict) and "abuse" in entity.get("roles", []):
            return _entity_org({"entities": [entity]})
    return None


def _event_date(events: list[Any], action: str) -> str | None:
    for event in events:
        if isinstance(event, dict) and event.get("eventAction") == action:
            return _string(event.get("eventDate"))
    return None


def _remarks(notices: list[Any]) -> list[str]:
    result: list[str] = []
    for notice in notices:
        if isinstance(notice, dict):
            description = notice.get("description")
            if isinstance(description, list):
                result.extend(str(item) for item in description if isinstance(item, str))
    return result


def _string(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _float(value: Any) -> float | None:
    return float(value) if isinstance(value, int | float) else None


def _nested_name(data: dict[str, Any], key: str) -> str | None:
    record = data.get(key)
    return _name_from_record(record) if isinstance(record, dict) else None


def _nested_code(data: dict[str, Any], key: str) -> str | None:
    record = data.get(key)
    return _string(record.get("iso_code")) if isinstance(record, dict) else None


def _name_from_record(record: dict[str, Any]) -> str | None:
    names = record.get("names")
    if isinstance(names, dict):
        return _string(names.get("en")) or next(
            (value for value in names.values() if isinstance(value, str)),
            None,
        )
    return None
