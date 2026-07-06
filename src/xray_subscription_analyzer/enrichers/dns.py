"""Structured DNS enrichment using dnspython."""

from __future__ import annotations

import ipaddress
import time
from collections.abc import Iterable
from urllib.parse import urlsplit

import dns.exception
import dns.name
import dns.rcode
import dns.resolver
import dns.reversename

from xray_subscription_analyzer.models import DnsEnrichment, DnsRecordSet, InspectReport

DEFAULT_RECORD_TYPES = ("A", "AAAA", "CNAME", "NS", "SOA", "MX", "TXT", "CAA")


def enrich_report_dns(
    report: InspectReport,
    *,
    resolver_specs: list[str],
    compare_resolvers: bool,
    timeout: float = 5.0,
) -> list[DnsEnrichment]:
    """Collect DNS enrichment for hostnames visible in an inspect report."""

    resolvers = _resolver_specs(resolver_specs, compare_resolvers=compare_resolvers)
    return inspect_hosts_dns(
        sorted(_hostnames_from_report(report)),
        resolver_specs=resolvers,
        timeout=timeout,
    )


def inspect_hosts_dns(
    hostnames: Iterable[str],
    *,
    resolver_specs: list[str],
    timeout: float = 5.0,
) -> list[DnsEnrichment]:
    """Inspect one or more hostnames with structured DNS queries."""

    results: list[DnsEnrichment] = []
    for hostname in hostnames:
        if not hostname:
            continue
        records: list[DnsRecordSet] = []
        for resolver_spec in resolver_specs:
            for record_type in _record_types_for_host(hostname):
                records.append(_query(hostname, record_type, resolver_spec, timeout=timeout))
        results.append(
            DnsEnrichment(
                hostname=hostname,
                records=records,
                cname_chain=_cname_chain(records),
            )
        )
    return results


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
            query_duration_ms=duration_ms,
        )
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers) as exc:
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
) -> DnsRecordSet:
    return DnsRecordSet(
        hostname=hostname,
        record_type=record_type,
        resolver=resolver_spec,
        query_duration_ms=(time.perf_counter() - started) * 1000,
        error=exc.__class__.__name__,
    )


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
