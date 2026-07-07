"""Simple Markdown and JSON report generation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import orjson

from xray_subscription_analyzer.models import (
    InspectReport,
    NormalizedConfiguration,
    ParsedConfiguration,
)


def write_report(report: InspectReport, *, output: Path, output_format: str) -> None:
    """Write a report in the requested simple format."""

    output.parent.mkdir(parents=True, exist_ok=True)
    if output_format == "markdown":
        output.write_text(render_markdown(report), encoding="utf-8")
        return
    if output_format == "json":
        output.write_bytes(
            orjson.dumps(render_json(report), option=orjson.OPT_INDENT_2 | orjson.OPT_SORT_KEYS)
        )
        return
    raise ValueError(f"Unsupported report format: {output_format}")


def render_markdown(report: InspectReport) -> str:
    """Render the simple Markdown report."""

    lines: list[str] = [
        "# Subscription Analysis Report",
        "",
        "## Source",
        "",
        f"- Input: {report.source.display}",
        f"- Source type: {report.source.kind}",
        f"- Request profile: {report.source.profile}",
    ]
    if report.fetch:
        lines.extend(
            [
                f"- HTTP status: {report.fetch.status_code}",
                f"- Content type: {report.fetch.content_type or 'unavailable'}",
                f"- Content encoding: {report.fetch.content_encoding or 'unavailable'}",
                f"- Response size: {report.fetch.response_size}",
            ]
        )
    transport_types = ", ".join(_transport_types(report.configurations)) or "unavailable"
    lines.extend(
        [
            "",
            "## Overview",
            "",
            f"- Detected format: {report.detection.detected_type}",
            f"- Configuration count: {len(report.configurations)}",
            f"- Transport types: {transport_types}",
        ]
    )
    for finding in report.findings:
        lines.append(f"- {finding.severity.upper()}: {finding.title}")
    for index, configuration in enumerate(report.configurations, start=1):
        lines.extend(_configuration_markdown(index, configuration))
    lines.extend(["", "## DNS", ""])
    lines.append(_dump(report.dns_policy.model_dump(mode="json") if report.dns_policy else {}))
    if report.dns_enrichment:
        lines.extend(["", "### DNS Enrichment", ""])
        lines.append(_dump([item.model_dump(mode="json") for item in report.dns_enrichment]))
    if report.endpoint_infrastructure:
        lines.extend(["", "## Endpoint Infrastructure", ""])
        for index, item in enumerate(report.endpoint_infrastructure, start=1):
            lines.extend(
                [
                    f"### Endpoint {index}",
                    "",
                    f"- Endpoint: {item.endpoint}",
                    f"- IP: {item.ip}",
                    "",
                    "#### Address Resolution",
                    "",
                    _dump(item.address_resolution),
                    "",
                    "#### Reverse DNS",
                    "",
                    _dump([record.model_dump(mode="json") for record in item.reverse_dns]),
                    "",
                    "#### Registry / RDAP",
                    "",
                    _dump([record.model_dump(mode="json") for record in item.registry]),
                    "",
                    "#### ASN and BGP",
                    "",
                    _dump([record.model_dump(mode="json") for record in item.asn]),
                    "",
                    "#### ISP and Network Operator",
                    "",
                    _dump(
                        [
                            {
                                "isp": record.isp,
                                "hosting_provider": record.hosting_provider,
                                "network_operator": record.network_operator,
                            }
                            for record in item.asn
                        ]
                    ),
                    "",
                    "#### Approximate IP Geolocation",
                    "",
                    _dump(
                        [
                            {
                                "country": record.country,
                                "country_code": record.country_code,
                                "registered_country": record.registered_country,
                                "registered_country_code": record.registered_country_code,
                                "region": record.region,
                                "city": record.city,
                                "timezone": record.timezone,
                                "asn": record.asn,
                                "as_name": record.as_name,
                                "provider": record.provider,
                                "database_version": record.database_version,
                                "confidence": record.confidence,
                                "evidence_type": record.evidence_type,
                                "error": record.error,
                            }
                            for record in item.geoip
                        ]
                    ),
                    "",
                    "#### Provider Conflicts",
                    "",
                    _dump([record.model_dump(mode="json") for record in item.provider_conflicts]),
                    "",
                ]
            )
    lines.extend(["", "## Routing", ""])
    lines.append(
        _dump(report.routing_policy.model_dump(mode="json") if report.routing_policy else {})
    )
    if report.findings:
        lines.extend(["", "### Static Routing and Analysis Findings", ""])
        for finding in report.findings:
            lines.append(
                f"- {finding.severity.upper()}: {finding.title} "
                f"(confidence {finding.confidence:.2f})"
            )
            lines.append(f"  - {finding.description}")
            if finding.rule_indices:
                lines.append(f"  - Rules: {', '.join(str(i) for i in finding.rule_indices)}")
            if finding.recommendation:
                lines.append(f"  - Recommendation: {finding.recommendation}")
    lines.extend(["", "## Balancers", ""])
    lines.append(_dump([item.model_dump(mode="json") for item in report.balancers]))
    lines.extend(["", "## Non-Proxy Outbounds", ""])
    action_lines = [_action_line(action) for action in report.actions if action.action != "proxy"]
    lines.extend(action_lines or ["None observed."])
    lines.extend(["", "## Availability", ""])
    if report.reachability:
        lines.append(_dump([item.model_dump(mode="json") for item in report.reachability]))
    else:
        lines.append("Not tested.")
    lines.extend(["", "## Validation", ""])
    if report.validation:
        lines.append(_dump([item.model_dump(mode="json") for item in report.validation]))
    else:
        lines.append("Not tested.")
    lines.extend(["", "## Unknown Fields", ""])
    unknowns = report.unknown_fields + [
        field for config in report.configurations for field in config.unknown_fields
    ]
    if unknowns:
        for field in unknowns:
            lines.append(f"- `{field.source_path}`: `{field.key}`")
    else:
        lines.append("None observed.")
    if report.field_diagnostics:
        lines.extend(["", "## Field Preservation Diagnostics", ""])
        summary = report.field_coverage_summary
        lines.extend(
            [
                f"- Total source fields: {summary.total_source_fields}",
                f"- Preserved: {summary.preserved}",
                f"- Transformed: {summary.transformed}",
                f"- Redacted: {summary.redacted}",
                f"- Unsupported: {summary.unsupported}",
                f"- Dropped: {summary.dropped}",
                f"- Coverage: {summary.coverage_percentage:.2f}%",
                "",
            ]
        )
        lines.extend(
            [
                (
                    "| Source JSON Pointer | Type | Present | Parser Target | Normalized Target | "
                    "Report Target | Status | Transformation | Redaction | Unsupported |"
                ),
                "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for record in report.field_diagnostics:
            lines.append(
                "| "
                f"`{record.source_json_pointer or record.source_pointer}` | "
                f"{record.source_value_type or ''} | "
                f"{record.source_value_present} | "
                f"{record.parser_target or record.parser_field or ''} | "
                f"{record.normalized_target or record.normalized_field or ''} | "
                f"{record.report_target or record.report_field or ''} | "
                f"{record.status.value} | "
                f"{record.transformation or ''} | "
                f"{record.redaction_reason or ''} | "
                f"{record.unsupported_reason or ''} |"
            )
    lines.append("")
    return "\n".join(lines)


def render_json(report: InspectReport) -> dict[str, Any]:
    """Render the simple JSON report without internal fingerprints."""

    return {
        "source": report.source.model_dump(mode="json"),
        "subscription": {
            "detected_format": report.detection.detected_type,
            "decoding_stages": [stage.model_dump(mode="json") for stage in report.decoding_stages],
        },
        "summary": {
            "configuration_count": len(report.configurations),
            "transport_types": _transport_types(report.configurations),
        },
        "configurations": [config.model_dump(mode="json") for config in report.configurations],
        "dns_policy": report.dns_policy.model_dump(mode="json") if report.dns_policy else {},
        "dns_enrichment": [item.model_dump(mode="json") for item in report.dns_enrichment],
        "endpoint_infrastructure": [
            item.model_dump(mode="json") for item in report.endpoint_infrastructure
        ],
        "routing_policy": report.routing_policy.model_dump(mode="json")
        if report.routing_policy
        else {},
        "balancers": [balancer.model_dump(mode="json") for balancer in report.balancers],
        "findings": [finding.model_dump(mode="json") for finding in report.findings],
        "validation": [item.model_dump(mode="json") for item in report.validation],
        "availability": [item.model_dump(mode="json") for item in report.reachability],
        "reachability": [item.model_dump(mode="json") for item in report.reachability],
        "unknown_fields": [field.model_dump(mode="json") for field in report.unknown_fields],
        "field_coverage_summary": report.field_coverage_summary.model_dump(mode="json"),
        "field_diagnostics": [
            record.model_dump(mode="json") for record in report.field_diagnostics
        ],
    }


def _configuration_markdown(index: int, configuration: NormalizedConfiguration) -> list[str]:
    connection = configuration.connection
    if configuration.hysteria2 is not None:
        return _hysteria2_configuration_markdown(index, configuration)
    stream = configuration.stream_settings
    lines = [
        "",
        f"## Configuration {index}",
        "",
        f"Name: {configuration.display_name or 'unavailable'}",
        "",
        "### Connection",
        "",
        f"- Protocol: {connection.protocol}",
        f"- Address: {connection.address or 'unavailable'}",
        f"- Port: {connection.port if connection.port is not None else 'unavailable'}",
        f"- UUID: {'present' if connection.uuid_present else 'absent'}",
        f"- Password: {'present' if connection.password_present else 'absent'}",
        f"- Encryption: {_display(connection.encryption)}",
        f"- Flow: {_display(connection.flow)}",
        "",
        "### Transport",
        "",
        f"- Type: {_record_value(stream.network) if stream and stream.network else 'unavailable'}",
        (
            f"- Security: "
            f"{_record_value(stream.security) if stream and stream.security else 'unavailable'}"
        ),
        "",
        "#### MUX",
        "",
        _dump(
            configuration.mux.model_dump(mode="json") if configuration.mux else {"present": False}
        ),
        "",
        "#### Stream Settings",
        "",
        _dump(stream.source_faithful if stream else {}),
        "",
        "#### Socket Options",
        "",
        _dump(stream.sockopt if stream and stream.sockopt is not None else {}),
        "",
        "### REALITY / TLS",
        "",
        _dump(
            {
                "realitySettings": stream.reality_settings if stream else None,
                "tlsSettings": stream.tls_settings if stream else None,
            }
        ),
        "",
        "#### TCP Settings",
        "",
        _dump(stream.tcp_settings if stream and stream.tcp_settings is not None else {}),
        "",
        "#### gRPC Settings",
        "",
        _dump(stream.grpc_settings if stream and stream.grpc_settings is not None else {}),
        "",
        "#### XHTTP Settings",
        "",
        _dump(stream.xhttp_settings if stream and stream.xhttp_settings is not None else {}),
        "",
        "#### WebSocket Settings",
        "",
        _dump(stream.ws_settings if stream and stream.ws_settings is not None else {}),
        "",
        "#### Additional Stream Settings",
        "",
        _dump(stream.network_specific if stream and stream.network_specific is not None else {}),
        "",
        "#### Source-Faithful Outbound",
        "",
        _dump(configuration.source_faithful),
        "",
        "### Additional or Unknown Fields",
        "",
    ]
    if configuration.unknown_fields:
        lines.extend(
            f"- `{field.source_path}`: `{field.key}`" for field in configuration.unknown_fields
        )
    else:
        lines.append("None observed.")
    return lines


def _hysteria2_configuration_markdown(
    index: int,
    configuration: NormalizedConfiguration,
) -> list[str]:
    connection = configuration.connection
    hy2 = configuration.hysteria2
    if hy2 is None:
        return []
    tls = hy2.tls
    obfs = hy2.obfuscation
    lines = [
        "",
        f"## Configuration {index} - {configuration.display_name or 'Name unavailable'}",
        "",
        "### Connection",
        "",
        "- Protocol: Hysteria 2",
        f"- Server: {hy2.server}",
        f"- Address: {connection.address or 'unavailable'}",
        f"- Port: {connection.port if connection.port is not None else 'unavailable'}",
        f"- Multi-port: {hy2.multi_port or 'unavailable'}",
        f"- Authentication: {'present' if hy2.auth else 'absent'}",
        f"- Realm mode: {'yes' if hy2.realm else 'no'}",
        "",
        "### Hysteria 2 TLS",
        "",
        _dump(
            tls.model_dump(mode="json")
            if tls
            else {
                "sni": None,
                "insecure": None,
                "pin_sha256_present": None,
            }
        ),
        "",
        "### Obfuscation",
        "",
        _dump(obfs.model_dump(mode="json") if obfs else {}),
        "",
        "### UDP Transport and Port Hopping",
        "",
        _dump(
            {
                "transport": hy2.transport.model_dump(mode="json") if hy2.transport else None,
                "port_set": hy2.port_set.model_dump(mode="json") if hy2.port_set else None,
            }
        ),
        "",
        "### Hysteria 2 QUIC",
        "",
        _dump(hy2.quic.model_dump(mode="json") if hy2.quic else {}),
        "",
        "### Hysteria 2 QUIC Socket Options",
        "",
        _dump(hy2.quic.sockopts if hy2.quic and hy2.quic.sockopts else {}),
        "",
        "### Congestion Control",
        "",
        _dump(hy2.congestion.model_dump(mode="json") if hy2.congestion else {}),
        "",
        "### Bandwidth",
        "",
        _dump(hy2.bandwidth.model_dump(mode="json") if hy2.bandwidth else {}),
        "",
        "### Resolver",
        "",
        _dump(hy2.resolver or {}),
        "",
        "### Local Client Modes",
        "",
        _dump(hy2.local_modes),
        "",
        "### Validation",
        "",
        "Not tested.",
        "",
        "### Availability",
        "",
        "Not tested.",
        "",
        "### Latency",
        "",
        "Not measured.",
        "",
        "### Unknown Fields",
        "",
        _dump(hy2.unknown_fields),
    ]
    if configuration.unknown_fields:
        lines.extend(
            ["", "### Additional or Unknown Fields", ""]
            + [f"- `{field.source_path}`: `{field.key}`" for field in configuration.unknown_fields]
        )
    return lines


def _action_line(action: ParsedConfiguration) -> str:
    protocol = action.source_faithful.get("protocol", "unknown")
    return f"- {action.action}: {protocol} at {action.source_pointer or 'unknown source'}"


def _transport_types(configurations: list[NormalizedConfiguration]) -> list[str]:
    values: set[str] = set()
    for config in configurations:
        if config.hysteria2 is not None:
            values.add("hysteria2")
        elif config.stream_settings and config.stream_settings.network:
            values.add(str(config.stream_settings.network.value))
    return sorted(values)


def _record_value(value: Any) -> Any:
    return value.value


def _display(value: Any) -> str:
    return "unavailable" if value is None else str(value)


def _dump(value: Any) -> str:
    rendered = orjson.dumps(
        value,
        option=orjson.OPT_INDENT_2 | orjson.OPT_SORT_KEYS,
    ).decode("utf-8")
    return f"```json\n{rendered}\n```"
