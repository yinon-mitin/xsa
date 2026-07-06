"""Structured DNS enrichment using dnspython."""

from __future__ import annotations

import ipaddress
import time
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

import dns.exception
import dns.name
import dns.rcode
import dns.resolver
import dns.reversename

from xray_subscription_analyzer.models import DnsEnrichment, DnsRecordSet, InspectReport
from xray_subscription_analyzer.storage.cache import EnrichmentCache

DEFAULT_RECORD_TYPES = ("A", "AAAA", "CNAME", "NS", "SOA", "MX", "TXT", "CAA")


@dataclass
class _QueryMemo:
    records: dict[tuple[str, str, str], DnsRecordSet]


def enrich_report_dns(
    report: InspectReport,
    *,
    resolver_specs: list[str],
    compare_resolvers: bool,
    timeout: float = 5.0,
    cache: EnrichmentCache | None = None,
    no_cache: bool = False,
    refresh_cache: bool = False,
    allow_stale_cache: bool = False,
    negative_ttl_seconds: int = 300,
) -> list[DnsEnrichment]:
    """Collect DNS enrichment for hostnames visible in an inspect report."""

    resolvers = _resolver_specs(resolver_specs, compare_resolvers=compare_resolvers)
    return inspect_hosts_dns(
        sorted(_hostnames_from_report(report)),
        resolver_specs=resolvers,
        timeout=timeout,
        cache=cache,
        no_cache=no_cache,
        refresh_cache=refresh_cache,
        allow_stale_cache=allow_stale_cache,
        negative_ttl_seconds=negative_ttl_seconds,
    )


def inspect_hosts_dns(
    hostnames: Iterable[str],
    *,
    resolver_specs: list[str],
    timeout: float = 5.0,
    cache: EnrichmentCache | None = None,
    no_cache: bool = False,
    refresh_cache: bool = False,
    allow_stale_cache: bool = False,
    negative_ttl_seconds: int = 300,
) -> list[DnsEnrichment]:
    """Inspect one or more hostnames with structured DNS queries."""

    results: list[DnsEnrichment] = []
    memo = _QueryMemo(records={})
    for hostname in hostnames:
        normalized = _normalize_hostname(hostname)
        if not normalized:
            continue
        records: list[DnsRecordSet] = []
        for resolver_spec in resolver_specs:
            for record_type in _record_types_for_host(normalized):
                records.append(
                    _query_cached(
                        normalized,
                        record_type,
                        resolver_spec,
                        timeout=timeout,
                        memo=memo,
                        cache=cache,
                        no_cache=no_cache,
                        refresh_cache=refresh_cache,
                        allow_stale_cache=allow_stale_cache,
                        negative_ttl_seconds=negative_ttl_seconds,
                    )
                )
        results.append(
            DnsEnrichment(
                hostname=normalized,
                records=records,
                cname_chain=_cname_chain(records),
            )
        )
    return results


def _query_cached(
    hostname: str,
    record_type: str,
    resolver_spec: str,
    *,
    timeout: float,
    memo: _QueryMemo,
    cache: EnrichmentCache | None,
    no_cache: bool,
    refresh_cache: bool,
    allow_stale_cache: bool,
    negative_ttl_seconds: int,
) -> DnsRecordSet:
    key = (hostname.lower().rstrip("."), record_type, resolver_spec)
    if key not in memo.records:
        memo.records[key] = _query_with_cache(
            hostname,
            record_type,
            resolver_spec,
            timeout=timeout,
            cache=cache,
            no_cache=no_cache,
            refresh_cache=refresh_cache,
            allow_stale_cache=allow_stale_cache,
            negative_ttl_seconds=negative_ttl_seconds,
        )
    return memo.records[key]


def _query_with_cache(
    hostname: str,
    record_type: str,
    resolver_spec: str,
    *,
    timeout: float,
    cache: EnrichmentCache | None,
    no_cache: bool,
    refresh_cache: bool,
    allow_stale_cache: bool,
    negative_ttl_seconds: int,
) -> DnsRecordSet:
    query_value = f"{resolver_spec}:{hostname}:{record_type}"
    if cache is not None and not no_cache and not refresh_cache:
        entry = cache.get(
            provider="dns",
            query_type=record_type,
            query_value=query_value,
            allow_stale=allow_stale_cache,
        )
        if entry is not None:
            return DnsRecordSet.model_validate(entry.result)
    record = _query(hostname, record_type, resolver_spec, timeout=timeout)
    if cache is not None and not no_cache:
        ttl = (
            record.ttl
            if record.status == "success" and record.ttl is not None
            else negative_ttl_seconds
        )
        cache.set(
            provider="dns",
            query_type=record_type,
            query_value=query_value,
            result=record.model_dump(mode="json"),
            ttl_seconds=ttl,
            source_ttl=record.ttl,
            status=record.status,
            error_class=record.error,
        )
    return record


def _query(hostname: str, record_type: str, resolver_spec: str, *, timeout: float) -> DnsRecordSet:
    resolver = _resolver(resolver_spec, timeout=timeout)
    query_name = _query_name(hostname, record_type)
    started = time.perf_counter()
    try:
        answer = resolver.resolve(query_name, record_type, raise_on_no_answer=False)
        duration_ms = (time.perf_counter() - started) * 1000
        return DnsRecordSet(
            hostname=hostname,
            record_type=record_type,
            resolver=resolver_spec,
            answers=[_answer_text(item) for item in answer],
            ttl=getattr(answer.rrset, "ttl", None) if answer.rrset is not None else None,
            response_code=dns.rcode.to_text(answer.response.rcode()) if answer.response else None,
            status="success" if answer.rrset is not None else "no_answer",
            query_duration_ms=duration_ms,
        )
    except dns.resolver.NoAnswer as exc:
        return _error_record(hostname, record_type, resolver_spec, started, exc, status="no_answer")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoNameservers) as exc:
        return _error_record(hostname, record_type, resolver_spec, started, exc)
    except (dns.exception.Timeout, dns.exception.DNSException, OSError) as exc:
        return _error_record(hostname, record_type, resolver_spec, started, exc)


def _resolver(spec: str, *, timeout: float) -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver(configure=spec == "system")
    resolver.lifetime = timeout
    resolver.timeout = timeout
    if spec != "system":
        resolver.nameservers = [spec]
    return resolver


def _query_name(hostname: str, record_type: str) -> str:
    if record_type == "PTR":
        return str(dns.reversename.from_address(hostname))
    return hostname


def _normalize_hostname(hostname: str) -> str:
    value = hostname.strip()
    if not value:
        return ""
    try:
        ipaddress.ip_address(value.rstrip("."))
        return value.rstrip(".")
    except ValueError:
        pass
    absolute = value.endswith(".")
    stripped = value.rstrip(".")
    try:
        ascii_name = dns.name.from_text(stripped).to_text(omit_final_dot=True)
    except (dns.exception.DNSException, UnicodeError):
        ascii_name = stripped.encode("idna").decode("ascii")
    return f"{ascii_name}." if absolute else ascii_name


def _record_types_for_host(hostname: str) -> tuple[str, ...]:
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        return DEFAULT_RECORD_TYPES
    return ("PTR",)


def _answer_text(value: object) -> str:
    return value.to_text() if hasattr(value, "to_text") else str(value)


def _error_record(
    hostname: str,
    record_type: str,
    resolver_spec: str,
    started: float,
    exc: BaseException,
    status: Literal["success", "no_answer", "error"] = "error",
) -> DnsRecordSet:
    return DnsRecordSet(
        hostname=hostname,
        record_type=record_type,
        resolver=resolver_spec,
        query_duration_ms=(time.perf_counter() - started) * 1000,
        status=status,
        response_code=_response_code_from_exception(exc),
        error=exc.__class__.__name__,
    )


def _response_code_from_exception(exc: BaseException) -> str | None:
    if isinstance(exc, dns.resolver.NXDOMAIN):
        return "NXDOMAIN"
    if isinstance(exc, dns.resolver.NoNameservers):
        return "SERVFAIL"
    if isinstance(exc, dns.resolver.NoAnswer):
        return "NOERROR"
    if isinstance(exc, dns.exception.Timeout):
        return "TIMEOUT"
    return None


def _resolver_specs(resolver_specs: list[str], *, compare_resolvers: bool) -> list[str]:
    if compare_resolvers:
        return resolver_specs or ["system", "1.1.1.1", "8.8.8.8", "9.9.9.9"]
    return resolver_specs or ["system"]


def _cname_chain(records: list[DnsRecordSet]) -> list[str]:
    chain: list[str] = []
    for record in records:
        if record.record_type == "CNAME":
            chain.extend(record.answers)
    return chain


def _hostnames_from_report(report: InspectReport) -> set[str]:
    hosts: set[str] = set()
    if report.source.kind == "url":
        parsed = urlsplit(report.source.display)
        if parsed.hostname:
            hosts.add(parsed.hostname)
    for config in report.configurations:
        connection = config.connection
        if connection.address and not _is_ip(connection.address):
            hosts.add(connection.address)
        stream = config.stream_settings
        if not stream:
            continue
        for value in [
            _dict_value(stream.reality_settings, "serverName"),
            _dict_value(stream.tls_settings, "serverName"),
            _dict_value(stream.grpc_settings, "authority"),
            _dict_value(stream.xhttp_settings, "host"),
            _dict_value(stream.ws_settings, "host"),
            _nested_host_header(stream.ws_settings),
        ]:
            if value and not _is_ip(value):
                hosts.add(value)
    if report.dns_policy:
        for server in report.dns_policy.servers:
            host = _dns_server_host(server)
            if host and not _is_ip(host):
                hosts.add(host)
    return hosts


def _dict_value(value: dict[str, object] | None, key: str) -> str | None:
    item = value.get(key) if isinstance(value, dict) else None
    return item if isinstance(item, str) else None


def _nested_host_header(value: dict[str, object] | None) -> str | None:
    headers = value.get("headers") if isinstance(value, dict) else None
    host = headers.get("Host") if isinstance(headers, dict) else None
    return host if isinstance(host, str) else None


def _dns_server_host(value: object) -> str | None:
    if isinstance(value, str):
        parsed = urlsplit(value)
        return parsed.hostname or value.split(":", 1)[0]
    if isinstance(value, dict):
        address = value.get("address")
        return address if isinstance(address, str) else None
    return None


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True
