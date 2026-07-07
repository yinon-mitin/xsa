"""Batch inspection helpers."""

from __future__ import annotations

import asyncio
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

from xray_subscription_analyzer.config import AppConfig
from xray_subscription_analyzer.errors import ExitCode, XsaError
from xray_subscription_analyzer.logging import redact_value
from xray_subscription_analyzer.models import InspectReport
from xray_subscription_analyzer.pipeline import inspect_input


class AggregateFinding(BaseModel):
    """Cross-source finding produced by batch orchestration."""

    title: str
    severity: str = "info"
    description: str
    source_indices: list[int] = Field(default_factory=list)


class BatchItemResult(BaseModel):
    """Result of one source in a batch."""

    index: int
    source_input: str
    sanitized_source: str
    output_path: Path | None
    report: InspectReport | None
    error: str | None = None
    duplicate_of: int | None = None


class BatchAnalysisResult(BaseModel):
    """Typed result for a multi-source inspect run."""

    run_id: str
    started_at: float
    completed_at: float
    sources: list[BatchItemResult]
    aggregate_findings: list[AggregateFinding] = Field(default_factory=list)
    succeeded: int
    partially_succeeded: int
    failed: int
    exit_status: int


async def inspect_batch(
    inputs: list[str],
    *,
    profile_name: str,
    output_dir: Path,
    output_format: str,
    config: AppConfig,
    max_concurrency: int,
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
) -> list[BatchItemResult]:
    """Inspect multiple inputs with bounded concurrency and failure isolation."""

    return (
        await inspect_batch_result(
            inputs,
            profile_name=profile_name,
            output_dir=output_dir,
            output_format=output_format,
            config=config,
            max_concurrency=max_concurrency,
            user_agent=user_agent,
            debug_fields=debug_fields,
            strict_preservation=strict_preservation,
            enrich_dns=enrich_dns,
            dns_resolvers=dns_resolvers,
            compare_dns_resolvers=compare_dns_resolvers,
            no_cache=no_cache,
            refresh_cache=refresh_cache,
            allow_stale_cache=allow_stale_cache,
            enrich_network=enrich_network,
            check_reachability=check_reachability,
            latency_samples=latency_samples,
            validate_protocols=validate_protocols,
        )
    ).sources


async def inspect_batch_result(
    inputs: list[str],
    *,
    profile_name: str,
    output_dir: Path,
    output_format: str,
    config: AppConfig,
    max_concurrency: int,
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
) -> BatchAnalysisResult:
    """Inspect multiple inputs and return a typed batch result."""

    started_at = time.time()
    output_dir.mkdir(parents=True, exist_ok=True)
    semaphore = asyncio.Semaphore(max_concurrency)
    host_locks: dict[str, asyncio.Lock] = {}
    seen: dict[str, int] = {}
    results: list[BatchItemResult | None] = [None] * len(inputs)

    async def run_one(index: int, value: str) -> None:
        sanitized = str(redact_value(value))
        duplicate_of = seen.get(value)
        if duplicate_of is None:
            seen[value] = index
        host = _host_key(value)
        lock = host_locks.setdefault(host, asyncio.Lock())
        async with semaphore, lock:
            if index > 0:
                await asyncio.sleep(0.05)
            output_path = output_dir / _report_filename(index, value, output_format)
            try:
                report = await inspect_input(
                    value,
                    profile_name=profile_name,
                    output=output_path,
                    output_format=output_format,
                    config=config,
                    user_agent=user_agent,
                    debug_fields=debug_fields,
                    strict_preservation=strict_preservation,
                    enrich_dns=enrich_dns,
                    dns_resolvers=dns_resolvers or [],
                    compare_dns_resolvers=compare_dns_resolvers,
                    no_cache=no_cache,
                    refresh_cache=refresh_cache,
                    allow_stale_cache=allow_stale_cache,
                    enrich_network=enrich_network,
                    check_reachability=check_reachability,
                    latency_samples=latency_samples,
                    validate_protocols=validate_protocols,
                )
            except XsaError as exc:
                results[index] = BatchItemResult(
                    index=index,
                    source_input=value,
                    sanitized_source=sanitized,
                    output_path=None,
                    report=None,
                    error=str(exc),
                    duplicate_of=duplicate_of,
                )
                return
            results[index] = BatchItemResult(
                index=index,
                source_input=value,
                sanitized_source=sanitized,
                output_path=output_path,
                report=report,
                duplicate_of=duplicate_of,
            )

    await asyncio.gather(*(run_one(index, value) for index, value in enumerate(inputs)))
    sources = [result for result in results if result is not None]
    failed = len([item for item in sources if item.error])
    succeeded = len(sources) - failed
    completed_at = time.time()
    return BatchAnalysisResult(
        run_id=str(uuid.uuid4()),
        started_at=started_at,
        completed_at=completed_at,
        sources=sources,
        aggregate_findings=_aggregate_findings(sources),
        succeeded=succeeded,
        partially_succeeded=0,
        failed=failed,
        exit_status=int(ExitCode.SOURCE if failed else ExitCode.OK),
    )


def write_aggregate_report(results: list[BatchItemResult], *, output_path: Path) -> None:
    """Write a simple aggregate comparison report."""

    output_path.parent.mkdir(parents=True, exist_ok=True)
    if output_path.suffix == ".json":
        import orjson

        output_path.write_bytes(
            orjson.dumps(
                _aggregate_json(results),
                option=orjson.OPT_INDENT_2 | orjson.OPT_SORT_KEYS,
            )
        )
        return
    output_path.write_text(_aggregate_markdown(results), encoding="utf-8")


def _aggregate_markdown(results: list[BatchItemResult]) -> str:
    data = _aggregate_json(results)
    comparison = data["comparison"]
    lines = [
        "# Aggregate Subscription Report",
        "",
        "## Sources",
        "",
    ]
    for item in results:
        status = "failed" if item.error else "ok"
        duplicate = (
            f"; duplicate of source {item.duplicate_of + 1}"
            if item.duplicate_of is not None
            else ""
        )
        report_path = str(item.output_path) if item.output_path else "unavailable"
        lines.append(
            f"- Source {item.index + 1}: {item.sanitized_source} -> {status}; "
            f"report: {report_path}{duplicate}"
        )
    lines.extend(
        [
            "",
            "## Comparison",
            "",
            f"- Protocols: {', '.join(comparison['protocols']) or 'unavailable'}",
            f"- Transports: {', '.join(comparison['transports']) or 'unavailable'}",
            f"- Security types: {', '.join(comparison['security_types']) or 'unavailable'}",
            f"- Endpoints: {len(comparison['endpoints'])}",
            f"- SNI values: {', '.join(comparison['sni_values']) or 'unavailable'}",
            f"- XHTTP variants: {len(comparison['xhttp_settings'])}",
            f"- gRPC variants: {len(comparison['grpc_settings'])}",
            f"- MUX variants: {len(comparison['mux'])}",
            f"- SockOpt variants: {len(comparison['sockopt'])}",
            f"- DNS policies: {len(comparison['dns_policy'])}",
            f"- Routing policies: {len(comparison['routing_policy'])}",
            f"- Endpoint IPs: {len(comparison['endpoint_ips'])}",
            f"- ASNs: {', '.join(comparison['asns']) or 'unavailable'}",
            f"- Countries: {', '.join(comparison['countries']) or 'unavailable'}",
            "- Reachability states: "
            f"{', '.join(comparison['reachability_states']) or 'unavailable'}",
        ]
    )
    return "\n".join(lines) + "\n"


def _aggregate_json(results: list[BatchItemResult]) -> dict[str, Any]:
    reports = [item.report for item in results if item.report is not None]
    return {
        "generated_at": time.time(),
        "sources": [
            {
                "index": item.index,
                "source": item.sanitized_source,
                "status": "failed" if item.error else "ok",
                "report": str(item.output_path) if item.output_path else None,
                "error": item.error,
                "duplicate_of": item.duplicate_of,
            }
            for item in results
        ],
        "comparison": {
            "protocols": sorted(
                {
                    config.connection.protocol
                    for report in reports
                    for config in report.configurations
                }
            ),
            "endpoints": sorted(
                {
                    f"{endpoint.host}:{endpoint.port}"
                    for report in reports
                    for config in report.configurations
                    for endpoint in config.endpoints
                }
            ),
            "transports": sorted(
                {
                    str(config.stream_settings.network.value)
                    for report in reports
                    for config in report.configurations
                    if config.stream_settings and config.stream_settings.network
                }
            ),
            "security_types": sorted(
                {
                    str(config.stream_settings.security.value)
                    for report in reports
                    for config in report.configurations
                    if config.stream_settings and config.stream_settings.security
                }
            ),
            "sni_values": sorted(
                {
                    str(config.stream_settings.reality_settings.get("serverName"))
                    for report in reports
                    for config in report.configurations
                    if config.stream_settings
                    and config.stream_settings.reality_settings
                    and config.stream_settings.reality_settings.get("serverName")
                }
            ),
            "xhttp_settings": [
                config.stream_settings.xhttp_settings
                for report in reports
                for config in report.configurations
                if config.stream_settings and config.stream_settings.xhttp_settings
            ],
            "grpc_settings": [
                config.stream_settings.grpc_settings
                for report in reports
                for config in report.configurations
                if config.stream_settings and config.stream_settings.grpc_settings
            ],
            "mux": [
                config.mux.model_dump(mode="json")
                for report in reports
                for config in report.configurations
                if config.mux is not None
            ],
            "sockopt": [
                config.stream_settings.sockopt
                for report in reports
                for config in report.configurations
                if config.stream_settings and config.stream_settings.sockopt is not None
            ],
            "dns_policy": [
                report.dns_policy.model_dump(mode="json")
                for report in reports
                if report.dns_policy is not None
            ],
            "routing_policy": [
                report.routing_policy.model_dump(mode="json")
                for report in reports
                if report.routing_policy is not None
            ],
            "endpoint_ips": sorted(
                {
                    address
                    for report in reports
                    for item in report.reachability
                    for address in item.dns_addresses
                }
            ),
            "asns": sorted(
                {
                    str(asn.asn)
                    for report in reports
                    for item in report.endpoint_infrastructure
                    for asn in item.asn
                    if asn.asn is not None
                }
            ),
            "countries": sorted(
                {
                    value
                    for report in reports
                    for item in report.endpoint_infrastructure
                    for value in [
                        *(registry.registration_country for registry in item.registry),
                        *(asn.registration_country for asn in item.asn),
                        *(geo.country_code for geo in item.geoip),
                    ]
                    if value
                }
            ),
            "reachability_states": sorted(
                {item.state for report in reports for item in report.reachability}
            ),
        },
    }


def _aggregate_findings(results: list[BatchItemResult]) -> list[AggregateFinding]:
    findings: list[AggregateFinding] = []
    duplicate_indices = [item.index for item in results if item.duplicate_of is not None]
    if duplicate_indices:
        findings.append(
            AggregateFinding(
                title="Duplicate inputs",
                description="One or more sources were duplicates of an earlier source.",
                source_indices=duplicate_indices,
            )
        )
    failed_indices = [item.index for item in results if item.error]
    if failed_indices:
        findings.append(
            AggregateFinding(
                title="Partial batch failure",
                severity="warning",
                description="At least one source failed without aborting the batch.",
                source_indices=failed_indices,
            )
        )
    return findings


def _host_key(value: str) -> str:
    parsed = urlsplit(value)
    return parsed.hostname or "local"


def _report_filename(index: int, _value: str, output_format: str) -> str:
    suffix = "json" if output_format == "json" else "md"
    return f"source-{index + 1:03d}.{suffix}"
