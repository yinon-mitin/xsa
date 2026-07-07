"""One-input inspection pipeline."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from xray_subscription_analyzer.analyzers.preservation import (
    build_preservation_diagnostics,
    has_dropped_fields,
    summarize_preservation,
)
from xray_subscription_analyzer.analyzers.routing import analyze_routing
from xray_subscription_analyzer.checkers.reachability import check_report_reachability
from xray_subscription_analyzer.config import AppConfig
from xray_subscription_analyzer.decoders.base64 import maybe_decode_base64
from xray_subscription_analyzer.detectors.formats import detect_payload
from xray_subscription_analyzer.enrichers.dns import enrich_report_dns
from xray_subscription_analyzer.enrichers.network import enrich_report_network
from xray_subscription_analyzer.errors import FieldPreservationError, ParsingError
from xray_subscription_analyzer.exporters.reports import write_report
from xray_subscription_analyzer.fetchers.http import fetch_url
from xray_subscription_analyzer.models import (
    AnalysisFinding,
    EvidenceType,
    InspectReport,
)
from xray_subscription_analyzer.normalizers.configurations import normalize_configurations
from xray_subscription_analyzer.parsers.share_links import (
    parse_hysteria2_client_config,
    parse_share_links,
)
from xray_subscription_analyzer.parsers.xray_json import (
    extract_dns_policy,
    extract_routing_policy,
    parse_xray_document,
)
from xray_subscription_analyzer.request_profiles import get_profile, profile_warnings
from xray_subscription_analyzer.sources import classify_input, load_local_payload
from xray_subscription_analyzer.storage.cache import EnrichmentCache
from xray_subscription_analyzer.validators.protocol import (
    ValidatorRegistry,
    validate_configurations,
)


async def inspect_input(
    value: str,
    *,
    profile_name: str,
    output: Path,
    output_format: str,
    config: AppConfig,
    user_agent: str | None = None,
    debug_fields: bool = False,
    strict_preservation: bool = False,
    enrich_dns: bool = False,
    dns_resolvers: list[str] | None = None,
    compare_dns_resolvers: bool = False,
    no_cache: bool = False,
    refresh_cache: bool = False,
    allow_stale_cache: bool = False,
    enrich_network: bool = False,
    check_reachability: bool = False,
    latency_samples: int = 1,
    validate_protocols: bool = False,
    validation_protocol: str | None = None,
) -> InspectReport:
    """Run the inspect pipeline and write one report."""

    source = classify_input(
        value,
        profile=profile_name,
        allow_private_sources=config.allow_private_sources,
    )
    payload: bytes
    fetch_result = None
    if source.kind == "url":
        headers = _profile_headers(profile_name, user_agent=user_agent)
        payload, fetch_result = await fetch_url(
            value,
            source=source,
            headers=headers,
            limits=config.limits,
            allow_private_sources=config.allow_private_sources,
        )
    else:
        payload = load_local_payload(value, source)

    initial_detection = detect_payload(payload)
    decoded_payload, stages = maybe_decode_base64(payload, limits=config.limits)
    final_detection = detect_payload(decoded_payload)
    parsed, unknowns, dns_policy, routing_policy = _parse_payload(decoded_payload)
    normalized = normalize_configurations(parsed)
    findings = _profile_findings(profile_name) + analyze_routing(routing_policy, parsed)
    diagnostics = build_preservation_diagnostics(parsed=parsed, normalized=normalized)
    report = InspectReport(
        source=source,
        fetch=fetch_result,
        detection=final_detection if stages else initial_detection,
        decoding_stages=stages,
        configurations=normalized,
        actions=parsed,
        dns_policy=dns_policy,
        routing_policy=routing_policy,
        balancers=routing_policy.balancers if routing_policy else [],
        findings=findings,
        unknown_fields=unknowns,
        field_diagnostics=diagnostics if debug_fields else [],
    )
    if debug_fields:
        report.field_diagnostics = build_preservation_diagnostics(
            parsed=parsed,
            normalized=normalized,
            report=report,
        )
        report.field_coverage_summary = summarize_preservation(report.field_diagnostics)
    if enrich_dns:
        cache = None if no_cache else EnrichmentCache(config.cache.path)
        report.dns_enrichment = enrich_report_dns(
            report,
            resolver_specs=dns_resolvers or [],
            compare_resolvers=compare_dns_resolvers,
            timeout=config.limits.request_timeout_seconds,
            cache=cache,
            no_cache=no_cache,
            refresh_cache=refresh_cache,
            allow_stale_cache=allow_stale_cache,
            negative_ttl_seconds=config.cache.dns_negative_ttl_seconds,
        )
    if enrich_network:
        cache = None if no_cache else EnrichmentCache(config.cache.path)
        report.endpoint_infrastructure = await enrich_report_network(
            report,
            config=config,
            cache=cache,
            no_cache=no_cache,
            refresh_cache=refresh_cache,
            allow_stale_cache=allow_stale_cache,
        )
    if check_reachability:
        report.reachability = await check_report_reachability(
            report,
            samples=max(1, latency_samples),
            timeout=config.limits.request_timeout_seconds,
        )
    if validate_protocols:
        from xray_subscription_analyzer.artifacts import collect_source_artifacts

        artifacts = await collect_source_artifacts(
            value,
            profile_name=profile_name,
            config=config,
            user_agent=user_agent,
        )
        report.validation = await validate_configurations(
            report.configurations,
            registry=ValidatorRegistry(config=config, artifacts=artifacts),
            protocol=validation_protocol,
            artifacts=artifacts,
        )
    write_report(report, output=output, output_format=output_format)
    if strict_preservation and has_dropped_fields(report.field_diagnostics):
        raise FieldPreservationError("Strict preservation failed: dropped fields were detected.")
    return report


def _profile_headers(profile_name: str, *, user_agent: str | None) -> dict[str, str]:
    profile = get_profile(profile_name)
    headers: dict[str, str] = {"Accept-Encoding": "gzip, deflate"}
    if profile.accept:
        headers["Accept"] = profile.accept
    if profile.accept_language:
        headers["Accept-Language"] = profile.accept_language
    headers.update(profile.headers)
    if user_agent:
        headers["User-Agent"] = user_agent
    elif profile.user_agent:
        headers["User-Agent"] = profile.user_agent
    return headers


def _parse_payload(payload: bytes) -> tuple[list[Any], list[Any], Any, Any]:
    text = payload.decode("utf-8", errors="replace")
    stripped = text.strip()
    if stripped.startswith(("{", "[")):
        try:
            document = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ParsingError(f"JSON payload could not be parsed: {exc}") from exc
        if isinstance(document, dict):
            hysteria2 = parse_hysteria2_client_config(document)
            if hysteria2 is not None:
                return [hysteria2], hysteria2.unknown_fields, None, None
        parsed, unknowns = parse_xray_document(document)
        return parsed, unknowns, extract_dns_policy(document), extract_routing_policy(document)
    parsed = parse_share_links(text)
    if parsed:
        return parsed, [], None, None
    try:
        yaml_document = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ParsingError("No supported configurations were found in the payload.") from exc
    if isinstance(yaml_document, dict):
        hysteria2 = parse_hysteria2_client_config(yaml_document)
        if hysteria2 is not None:
            return [hysteria2], hysteria2.unknown_fields, None, None
    raise ParsingError("No supported configurations were found in the payload.")


def _profile_findings(profile_name: str) -> list[AnalysisFinding]:
    profile = get_profile(profile_name)
    warnings = profile_warnings(profile)
    if profile.name == "generic" and not profile.stale:
        return []
    return [
        AnalysisFinding(
            title=f"Request profile '{profile_name}' warning",
            severity="info",
            evidence_type=EvidenceType.HEURISTIC,
            description="; ".join(warnings)
            or "Request-profile emulation metadata has no warnings.",
            confidence=1.0,
        )
        for _warning in (warnings or ["ok"])
    ][:1]
