"""Streaming line-delimited proxy-link file analysis."""

from __future__ import annotations

import asyncio
import csv
import hashlib
import json
import os
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit
from uuid import UUID

import orjson
from pydantic import SecretStr

from xray_subscription_analyzer.artifacts import (
    collect_source_artifacts,
    reconstruct_outbound_from_share_link,
)
from xray_subscription_analyzer.config import AppConfig
from xray_subscription_analyzer.correlation.fingerprints import sha256_fingerprint
from xray_subscription_analyzer.errors import ParsingError, StorageError
from xray_subscription_analyzer.models import (
    ConnectionSettings,
    DuplicateGroup,
    EvidenceRecord,
    EvidenceType,
    FieldState,
    LinkFileAnalysisResult,
    LinkFileItem,
    MuxSettings,
    NormalizedConfiguration,
    ParsedConfiguration,
    Provenance,
    StreamSettings,
    ValidationContext,
)
from xray_subscription_analyzer.normalizers.configurations import normalize_configurations
from xray_subscription_analyzer.parsers.share_links import (
    HYSTERIA2_SCHEMES,
    parse_hysteria2_link,
    parse_shadowsocks_link,
    parse_trojan_link,
    parse_vless_link,
    parse_vmess_link,
)
from xray_subscription_analyzer.validators.protocol import ValidatorRegistry
from xray_subscription_analyzer.validators.xray import (
    XrayBinary,
    configured_binaries,
    validate_config_file,
)

SUPPORTED_LINK_FILE_SCHEMES = {
    "vless",
    "vmess",
    "trojan",
    "ss",
    "socks",
    "http",
    "https",
    *HYSTERIA2_SCHEMES,
}


def inspect_link_file(
    path: Path,
    *,
    config: AppConfig,
    output: Path | None = None,
    output_format: str = "markdown",
    deduplicate: bool = True,
    keep_duplicates: bool = True,
    continue_on_error: bool = True,
    fail_fast: bool = False,
    chunk_size: int | None = None,
    max_detailed_configurations: int | None = None,
    validate_xray: bool = False,
    validate_protocols: bool = False,
    xray_binaries: list[XrayBinary] | None = None,
) -> LinkFileAnalysisResult:
    """Analyze a line-delimited proxy-link file and optionally write a report."""

    result = parse_link_file(
        path,
        config=config,
        continue_on_error=continue_on_error,
        fail_fast=fail_fast,
        chunk_size=chunk_size,
    )
    if deduplicate:
        _mark_duplicates(result)
    if validate_xray:
        validate_link_file_items(
            result,
            binaries=configured_binaries() if xray_binaries is None else xray_binaries,
        )
    if validate_protocols:
        validate_link_file_items_protocol(result, config=config)
    if not keep_duplicates:
        result.errors.append("Duplicate observations were marked; source lines were retained.")
    result.unique_configurations = len(
        {
            item.normalized_configuration_id
            for item in result.items
            if item.configuration is not None and item.normalized_configuration_id
        }
    )
    result.unique_endpoints = len(
        {
            f"{item.configuration.connection.address}:{item.configuration.connection.port}"
            for item in result.items
            if item.configuration is not None
            and item.configuration.connection.address
            and item.configuration.connection.port
        }
    )
    if output is not None:
        write_link_file_report(
            result,
            output=output,
            output_format=output_format,
            max_detailed_configurations=(
                max_detailed_configurations
                if max_detailed_configurations is not None
                else config.link_files.max_detailed_configurations
            ),
        )
    return result


def parse_link_file(
    path: Path,
    *,
    config: AppConfig,
    continue_on_error: bool = True,
    fail_fast: bool = False,
    chunk_size: int | None = None,
) -> LinkFileAnalysisResult:
    """Stream a local file and parse one proxy link per non-comment line."""

    source = path.expanduser()
    if not source.is_file():
        raise StorageError("Link input path is not a regular file.")
    size = source.stat().st_size
    if size > config.link_files.maximum_file_size_bytes:
        raise StorageError("Link file exceeds configured maximum size.")
    result = LinkFileAnalysisResult(source_file=str(source), file_size=size)
    maximum_links = config.link_files.maximum_links
    effective_chunk_size = chunk_size or config.link_files.default_chunk_size
    if effective_chunk_size <= 0:
        raise StorageError("Chunk size must be positive.")
    parsed_or_failed = 0
    with source.open("rb") as handle:
        for line_number, raw in enumerate(handle, start=1):
            result.lines_read = line_number
            item = _parse_line(
                raw,
                line_number=line_number,
                source_file=str(source),
                config=config,
            )
            if item.parse_status == "ignored":
                if item.parse_error == "empty_line":
                    result.empty_lines += 1
                elif item.parse_error == "comment_line":
                    result.comment_lines += 1
            elif item.parse_status == "parsed":
                result.parsed_links += 1
                parsed_or_failed += 1
            elif item.parse_status == "unsupported":
                result.unsupported_links += 1
                parsed_or_failed += 1
            else:
                result.malformed_links += 1
                parsed_or_failed += 1
            result.items.append(item)
            if item.parse_status == "malformed" and fail_fast:
                raise ParsingError(f"Malformed link at line {line_number}: {item.parse_error}")
            if item.parse_status == "malformed" and not continue_on_error:
                break
            if parsed_or_failed > maximum_links:
                raise StorageError("Link file exceeds configured maximum link count.")
    return result


def write_link_file_report(
    result: LinkFileAnalysisResult,
    *,
    output: Path,
    output_format: str,
    max_detailed_configurations: int,
) -> None:
    """Write a Markdown, JSON, JSONL, CSV, or Parquet link-file report."""

    output.parent.mkdir(parents=True, exist_ok=True)
    if output_format == "markdown":
        output.write_text(
            render_link_file_markdown(
                result,
                max_detailed_configurations=max_detailed_configurations,
            ),
            encoding="utf-8",
        )
        return
    if output_format == "json":
        output.write_bytes(
            orjson.dumps(
                result.model_dump(mode="json", exclude={"items": {"__all__": {"raw_line"}}}),
                option=orjson.OPT_INDENT_2 | orjson.OPT_APPEND_NEWLINE,
            )
        )
        return
    if output_format == "jsonl":
        with output.open("wb") as handle:
            for item in result.items:
                handle.write(orjson.dumps(_jsonl_record(item), option=orjson.OPT_APPEND_NEWLINE))
        return
    if output_format == "csv":
        _write_csv(result, output)
        return
    if output_format == "parquet":
        _write_parquet(result, output)
        return
    raise StorageError(f"Unsupported inspect-links output format: {output_format}")


def render_link_file_markdown(
    result: LinkFileAnalysisResult,
    *,
    max_detailed_configurations: int,
) -> str:
    """Render the aggregate Markdown report for a link file."""

    protocol_counts: Counter[str] = Counter()
    transport_counts: Counter[tuple[str, str]] = Counter()
    endpoint_rows: dict[tuple[str, int], dict[str, Any]] = {}
    for item in result.items:
        config = item.configuration
        if config is None:
            continue
        protocol_counts[config.connection.protocol] += 1
        network, security = _transport_summary(config)
        transport_counts[(str(network), str(security))] += 1
        if config.connection.address and config.connection.port:
            key = (config.connection.address, config.connection.port)
            row = endpoint_rows.setdefault(
                key,
                {
                    "protocols": set(),
                    "transports": set(),
                    "configurations": 0,
                },
            )
            row["protocols"].add(config.connection.protocol)
            row["transports"].add(str(network))
            row["configurations"] += 1
    lines = [
        "# Proxy Link File Analysis",
        "",
        "## Source",
        f"- File: {result.source_file}",
        f"- Size: {result.file_size}",
        f"- Lines read: {result.lines_read}",
        f"- Empty lines: {result.empty_lines}",
        f"- Comment lines: {result.comment_lines}",
        f"- Parsed links: {result.parsed_links}",
        f"- Malformed links: {result.malformed_links}",
        f"- Unsupported links: {result.unsupported_links}",
        f"- Duplicate links: {result.duplicate_links}",
        f"- Unique configurations: {result.unique_configurations}",
        f"- Unique endpoints: {result.unique_endpoints}",
        "",
        "## Protocol Summary",
        "| Protocol | Count |",
        "|---|---:|",
    ]
    lines.extend(f"| {protocol} | {count} |" for protocol, count in sorted(protocol_counts.items()))
    lines.extend(["", "## Transport Summary", "| Transport | Security | Count |", "|---|---|---:|"])
    lines.extend(
        f"| {network} | {security} | {count} |"
        for (network, security), count in sorted(transport_counts.items())
    )
    lines.extend(
        [
            "",
            "## Endpoint Summary",
            "| Endpoint | Port | Protocols | Transports | Configurations |",
            "|---|---:|---|---|---:|",
        ]
    )
    for (host, port), row in sorted(endpoint_rows.items()):
        lines.append(
            f"| {host} | {port} | {', '.join(sorted(row['protocols']))} | "
            f"{', '.join(sorted(row['transports']))} | {row['configurations']} |"
        )
    lines.extend(["", "## Configuration Details", ""])
    detailed = [item for item in result.items if item.configuration is not None]
    for item in detailed[:max_detailed_configurations]:
        config = item.configuration
        if config is None:
            continue
        name = config.display_name or f"Line {item.line_number}"
        lines.extend([f"### Line {item.line_number} - {name}", ""])
        if config.hysteria2 is not None:
            lines.extend(_hysteria2_link_markdown(config, item.validation))
        else:
            stream = _stream(config)
            lines.extend(
                [
                    "#### Connection",
                    f"- Protocol: {config.connection.protocol}",
                    f"- Address: {config.connection.address or 'unavailable'}",
                    f"- Port: {config.connection.port or 'unavailable'}",
                    f"- Flow: {config.connection.flow or 'unavailable'}",
                    "",
                    "#### Transport",
                    f"- Network: {_record_value(stream.network) or 'unavailable'}",
                    f"- Security: {_record_value(stream.security) or 'unavailable'}",
                    "",
                    "#### REALITY / TLS",
                    _dump(stream.reality_settings or stream.tls_settings or {}),
                    "",
                    "#### MUX",
                    _dump(config.mux.model_dump(mode="json") if config.mux else {}),
                    "",
                    "#### Stream Settings",
                    _dump(stream.model_dump(mode="json")),
                    "",
                    "#### SockOpt",
                    _dump(stream.sockopt or {}),
                    "",
                    "#### gRPC",
                    _dump(stream.grpc_settings or {}),
                    "",
                    "#### XHTTP",
                    _dump(stream.xhttp_settings or {}),
                    "",
                    "#### Validation",
                    _dump(item.validation or [{"status": "not_tested"}]),
                    "",
                    "#### Enrichment",
                    "Not collected in this report slice.",
                    "",
                    "#### Availability",
                    "Not tested.",
                    "",
                ]
            )
    if len(detailed) > max_detailed_configurations:
        lines.append(
            f"Details truncated to {max_detailed_configurations} configurations; "
            "use JSONL for all records."
        )
    lines.extend(["", "## Duplicate Groups", ""])
    if result.duplicate_groups:
        for group in result.duplicate_groups:
            lines.append(
                f"- {group.kind}: canonical line {group.canonical_member}; "
                f"members {', '.join(str(item) for item in group.member_line_numbers)}"
            )
    else:
        lines.append("None observed.")
    lines.extend(
        [
            "",
            "## Parse Failures",
            "| Line | Error category | Sanitized explanation |",
            "|---:|---|---|",
        ]
    )
    failures = [item for item in result.items if item.parse_status in {"malformed", "unsupported"}]
    if failures:
        for item in failures:
            lines.append(
                f"| {item.line_number} | {item.parse_error or item.parse_status} | "
                f"{item.parse_status} |"
            )
    else:
        lines.append("| - | - | None observed. |")
    lines.extend(["", "## Shared Patterns", ""])
    lines.append("Duplicate and endpoint reuse groups are listed above when present.")
    lines.extend(["", "## Outliers", ""])
    lines.append("No statistical outlier analysis is implemented for this report slice.")
    lines.extend(["", "## Unknown Fields", ""])
    unknown_count = sum(
        len(item.configuration.unknown_fields)
        for item in result.items
        if item.configuration is not None
    )
    lines.append(f"Unknown fields preserved: {unknown_count}")
    return "\n".join(lines) + "\n"


def _parse_line(
    raw: bytes,
    *,
    line_number: int,
    source_file: str,
    config: AppConfig,
) -> LinkFileItem:
    raw = raw.rstrip(b"\n")
    if raw.endswith(b"\r"):
        raw = raw[:-1]
    if line_number == 1 and raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    raw_hash = hashlib.sha256(raw).hexdigest()
    if len(raw) > config.link_files.maximum_line_length_bytes:
        return _item(
            source_file,
            line_number,
            raw,
            raw_hash,
            "malformed",
            parse_error="oversized_line",
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return _item(
            source_file,
            line_number,
            raw,
            raw_hash,
            "malformed",
            parse_error="invalid_uri",
        )
    stripped = text.strip()
    if not stripped:
        return _item(source_file, line_number, raw, raw_hash, "ignored", parse_error="empty_line")
    if stripped.startswith("#"):
        return _item(
            source_file,
            line_number,
            raw,
            raw_hash,
            "ignored",
            parse_error="comment_line",
        )
    parsed = urlsplit(stripped)
    scheme = parsed.scheme.lower()
    if scheme not in SUPPORTED_LINK_FILE_SCHEMES:
        return _item(
            source_file,
            line_number,
            raw,
            raw_hash,
            "unsupported",
            source_scheme=scheme or None,
            parse_error="unsupported_scheme",
        )
    try:
        _validate_uri(parsed, scheme)
        parsed_config = _parse_supported_link(stripped, scheme, index=line_number - 1)
        if parsed_config is None:
            return _item(
                source_file,
                line_number,
                raw,
                raw_hash,
                "malformed",
                source_scheme=scheme,
                parse_error="invalid_base64",
            )
        normalized = normalize_configurations([parsed_config])
        if not normalized:
            return _item(
                source_file,
                line_number,
                raw,
                raw_hash,
                "malformed",
                source_scheme=scheme,
                parse_error="internal_parser_error",
            )
    except ValueError as exc:
        return _item(
            source_file,
            line_number,
            raw,
            raw_hash,
            "malformed",
            source_scheme=scheme,
            parse_error=str(exc),
        )
    except Exception:
        return _item(
            source_file,
            line_number,
            raw,
            raw_hash,
            "malformed",
            source_scheme=scheme,
            parse_error="internal_parser_error",
        )
    normalized_id = sha256_fingerprint(normalized[0].model_dump(mode="json"))
    return _item(
        source_file,
        line_number,
        raw,
        raw_hash,
        "parsed",
        source_scheme=scheme,
        configuration=normalized[0],
        normalized_configuration_id=normalized_id,
    )


def validate_link_file_items(
    result: LinkFileAnalysisResult,
    *,
    binaries: list[XrayBinary],
) -> None:
    """Validate generated configs for parsed link-file items with configured Xray binaries."""

    for item in result.items:
        if item.configuration is None or item.parse_status not in {"parsed", "duplicate"}:
            continue
        if not binaries:
            item.validation = [{"status": "xray_missing", "valid": False}]
            continue
        if item.configuration.connection.protocol == "hysteria2":
            item.validation = [
                {
                    "status": "unsupported_validator",
                    "valid": False,
                    "protocol": "hysteria2",
                    "validator": "xray",
                    "error": "Hysteria 2 configurations require the Hysteria validator.",
                }
            ]
            continue
        link = item.raw_line.get_secret_value().strip()
        try:
            outbound = reconstruct_outbound_from_share_link(link, index=item.line_number)
            config = _generated_validation_config(outbound)
            item.validation = _validate_generated_config(config, binaries=binaries)
        except Exception as exc:
            item.validation = [
                {
                    "status": "config_generation_failed",
                    "valid": False,
                    "error": exc.__class__.__name__,
                }
            ]


def validate_link_file_items_protocol(
    result: LinkFileAnalysisResult,
    *,
    config: AppConfig,
) -> None:
    """Validate parsed link-file items through the protocol validator registry."""

    artifacts = asyncio.run(
        collect_source_artifacts(result.source_file, profile_name="generic", config=config)
    )
    registry = ValidatorRegistry(config=config, artifacts=artifacts)
    for item in result.items:
        if item.configuration is None or item.parse_status not in {"parsed", "duplicate"}:
            continue
        validator = registry.get_for_protocol(item.configuration.connection.protocol)
        if validator is None:
            item.validation = [{"status": "validator_unsupported", "valid": None}]
            continue
        validation = asyncio.run(
            validator.validate(item.configuration, context=ValidationContext())
        )
        item.validation = [validation.model_dump(mode="json")]


def _parse_supported_link(
    value: str,
    scheme: str,
    *,
    index: int,
) -> ParsedConfiguration | None:
    if scheme == "vless":
        return parse_vless_link(value, index=index)
    if scheme == "trojan":
        return parse_trojan_link(value, index=index)
    if scheme == "vmess":
        return parse_vmess_link(value, index=index)
    if scheme == "ss":
        return parse_shadowsocks_link(value, index=index)
    if scheme in HYSTERIA2_SCHEMES:
        return parse_hysteria2_link(value, index=index)
    if scheme in {"socks", "http", "https"}:
        return _parse_simple_proxy_link(value, scheme=scheme, index=index)
    return None


def _parse_simple_proxy_link(value: str, *, scheme: str, index: int) -> ParsedConfiguration:
    parsed = urlsplit(value)
    pointer = f"/links/{index}"
    provenance = Provenance(source="link-file", source_pointer=pointer, parser=f"{scheme}-link")
    display_name = unquote(parsed.fragment) if parsed.fragment else None
    protocol = "http" if scheme in {"http", "https"} else "socks"
    security = "tls" if scheme == "https" else "none"
    return ParsedConfiguration(
        parser_name=f"{scheme}-link",
        source_pointer=pointer,
        source_faithful={
            "scheme": scheme,
            "host": parsed.hostname,
            "port": parsed.port,
            "fragment": display_name,
        },
        connection=ConnectionSettings(
            protocol=protocol,
            address=parsed.hostname,
            port=parsed.port,
            password_present=bool(parsed.password),
            source_display_name=display_name,
        ),
        stream_settings=StreamSettings(
            network=EvidenceRecord(
                value="tcp",
                evidence_type=EvidenceType.OBSERVED,
                provenance=provenance,
                state=FieldState.VALUE,
            ),
            security=EvidenceRecord(
                value=security,
                evidence_type=EvidenceType.OBSERVED,
                provenance=provenance,
                state=FieldState.VALUE,
            ),
            source_faithful={"network": "tcp", "security": security},
        ),
        mux=MuxSettings(present=False),
    )


def _validate_uri(parsed: Any, scheme: str) -> None:
    if not parsed.scheme:
        raise ValueError("invalid_uri")
    if scheme == "vless":
        try:
            UUID(unquote(parsed.username or ""))
        except ValueError as exc:
            raise ValueError("invalid_uuid") from exc
    if scheme in {"vless", "trojan", "ss", "socks", "http", "https"}:
        if not parsed.hostname:
            raise ValueError("missing_host")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError("invalid_port") from exc
        if port is None:
            raise ValueError("missing_port")
    if scheme in HYSTERIA2_SCHEMES:
        if not parsed.hostname:
            raise ValueError("missing_host")
        _validate_hysteria2_port(parsed.netloc)


def _item(
    source_file: str,
    line_number: int,
    raw: bytes,
    raw_hash: str,
    status: str,
    *,
    source_scheme: str | None = None,
    parse_error: str | None = None,
    configuration: NormalizedConfiguration | None = None,
    normalized_configuration_id: str | None = None,
) -> LinkFileItem:
    return LinkFileItem(
        source_file=source_file,
        line_number=line_number,
        source_scheme=source_scheme,
        raw_line=SecretStr(raw.decode("utf-8", errors="replace")),
        raw_line_hash=raw_hash,
        parse_status=status,  # type: ignore[arg-type]
        parse_error=parse_error,
        normalized_configuration_id=normalized_configuration_id,
        configuration=configuration,
    )


def _mark_duplicates(result: LinkFileAnalysisResult) -> None:
    groups: list[DuplicateGroup] = []
    for kind, buckets in [
        ("exact_source_line_duplicate", _bucket_exact(result.items)),
        ("same_normalized_configuration", _bucket_config(result.items)),
        ("same_endpoint", _bucket_endpoint(result.items)),
        ("same_endpoint_and_transport", _bucket_endpoint_transport(result.items)),
        ("same_transport_profile", _bucket_transport(result.items)),
    ]:
        for key, members in buckets.items():
            if len(members) < 2:
                continue
            lines = [item.line_number for item in members]
            group_id = f"{kind}:{hashlib.sha256(str(key).encode()).hexdigest()[:12]}"
            for item in members[1:]:
                item.parse_status = "duplicate"
                item.duplicate_group = group_id
            members[0].duplicate_group = group_id
            groups.append(
                DuplicateGroup(
                    kind=kind,
                    member_line_numbers=lines,
                    canonical_member=lines[0],
                    evidence=[str(key)],
                )
            )
    result.duplicate_groups = groups
    result.duplicate_links = len(
        {item.line_number for item in result.items if item.parse_status == "duplicate"}
    )


def _bucket_exact(items: list[LinkFileItem]) -> dict[str, list[LinkFileItem]]:
    buckets: dict[str, list[LinkFileItem]] = defaultdict(list)
    for item in items:
        if item.parse_status == "parsed":
            buckets[item.raw_line_hash].append(item)
    return buckets


def _bucket_config(items: list[LinkFileItem]) -> dict[str, list[LinkFileItem]]:
    buckets: dict[str, list[LinkFileItem]] = defaultdict(list)
    for item in items:
        if item.configuration is not None and item.normalized_configuration_id:
            buckets[item.normalized_configuration_id].append(item)
    return buckets


def _bucket_endpoint(items: list[LinkFileItem]) -> dict[str, list[LinkFileItem]]:
    buckets: dict[str, list[LinkFileItem]] = defaultdict(list)
    for item in items:
        config = item.configuration
        if config and config.connection.address and config.connection.port:
            buckets[f"{config.connection.address}:{config.connection.port}"].append(item)
    return buckets


def _bucket_endpoint_transport(items: list[LinkFileItem]) -> dict[str, list[LinkFileItem]]:
    buckets: dict[str, list[LinkFileItem]] = defaultdict(list)
    for item in items:
        config = item.configuration
        if config and config.connection.address and config.connection.port:
            network, security = _transport_summary(config)
            buckets[
                f"{config.connection.address}:{config.connection.port}:{network}:{security}"
            ].append(item)
    return buckets


def _bucket_transport(items: list[LinkFileItem]) -> dict[str, list[LinkFileItem]]:
    buckets: dict[str, list[LinkFileItem]] = defaultdict(list)
    for item in items:
        config = item.configuration
        if config:
            network, security = _transport_summary(config)
            if config.hysteria2 is not None:
                profile = {
                    "protocol": "hysteria2",
                    "tls": config.hysteria2.tls.model_dump(mode="json")
                    if config.hysteria2.tls
                    else None,
                    "obfuscation": config.hysteria2.obfuscation.model_dump(mode="json")
                    if config.hysteria2.obfuscation
                    else None,
                    "multi_port": config.hysteria2.multi_port,
                }
            else:
                stream = _stream(config)
                profile = {
                    "network": network,
                    "security": security,
                    "reality": stream.reality_settings,
                    "tls": stream.tls_settings,
                    "grpc": stream.grpc_settings,
                    "xhttp": stream.xhttp_settings,
                    "sockopt": stream.sockopt,
                    "mux": config.mux.model_dump(mode="json") if config.mux else None,
                }
            buckets[sha256_fingerprint(profile)].append(item)
    return buckets


def _jsonl_record(item: LinkFileItem) -> dict[str, Any]:
    return {
        "line_number": item.line_number,
        "status": item.parse_status,
        "source_scheme": item.source_scheme,
        "configuration": item.configuration.model_dump(mode="json")
        if item.configuration is not None
        else None,
        "validation": item.validation,
        "enrichment": {},
        "availability": {},
        "errors": [item.parse_error] if item.parse_error else [],
    }


def _write_csv(result: LinkFileAnalysisResult, output: Path) -> None:
    with output.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(_csv_row(None).keys()))
        writer.writeheader()
        for item in result.items:
            writer.writerow(_csv_row(item))


def _write_parquet(result: LinkFileAnalysisResult, output: Path) -> None:
    try:
        import pyarrow as pa  # type: ignore[import-not-found]
        import pyarrow.parquet as pq  # type: ignore[import-not-found]
    except ImportError as exc:
        raise StorageError("Parquet output requires optional dependency 'pyarrow'.") from exc
    table = pa.Table.from_pylist([_csv_row(item) for item in result.items])
    pq.write_table(table, output)


def _csv_row(item: LinkFileItem | None) -> dict[str, Any]:
    config = item.configuration if item else None
    stream = config.stream_settings if config else None
    connection = config.connection if config else None
    hysteria2 = config.hysteria2 if config else None
    xhttp = stream.xhttp_settings if stream and stream.xhttp_settings else {}
    grpc = stream.grpc_settings if stream and stream.grpc_settings else {}
    reality = stream.reality_settings if stream and stream.reality_settings else {}
    mux = config.mux if config else None
    return {
        "source_file": item.source_file if item else None,
        "line_number": item.line_number if item else None,
        "display_name": config.display_name if config else None,
        "protocol": connection.protocol if connection else None,
        "address": connection.address if connection else None,
        "port": connection.port if connection else None,
        "network": _transport_summary(config)[0] if config else None,
        "security": _transport_summary(config)[1] if config else None,
        "flow": connection.flow if connection else None,
        "sni": hysteria2.tls.sni if hysteria2 and hysteria2.tls else reality.get("serverName"),
        "fingerprint": reality.get("fingerprint"),
        "reality_public_key_present": bool(reality.get("publicKey")),
        "short_id_present": bool(reality.get("shortId")),
        "path": xhttp.get("path") if isinstance(xhttp, dict) else None,
        "host": xhttp.get("host") if isinstance(xhttp, dict) else None,
        "service_name": grpc.get("serviceName") if isinstance(grpc, dict) else None,
        "xhttp_mode": xhttp.get("mode") if isinstance(xhttp, dict) else None,
        "mux_enabled": mux.enabled.value if mux and mux.enabled else None,
        "mux_concurrency": mux.concurrency.value if mux and mux.concurrency else None,
        "tcp_congestion": stream.sockopt.get("tcpCongestion")
        if stream and stream.sockopt
        else None,
        "asn": None,
        "asn_name": None,
        "bgp_prefix": None,
        "isp": None,
        "country": None,
        "city": None,
        "dns_status": None,
        "tcp_status": None,
        "tls_status": None,
        "xray_validation_status": _validation_status(item) if item else None,
        "proxy_status": None,
        "parse_status": item.parse_status if item else None,
        "error_class": item.parse_error if item else None,
    }


def _record_value(record: EvidenceRecord | None) -> Any:
    return record.value if record is not None else None


def _generated_validation_config(outbound: dict[str, Any]) -> dict[str, Any]:
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "xsa-local-socks",
                "listen": "127.0.0.1",
                "port": 10808,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
            }
        ],
        "outbounds": [outbound, {"protocol": "freedom", "tag": "direct"}],
    }


def _validate_generated_config(
    payload: dict[str, Any],
    *,
    binaries: list[XrayBinary],
) -> list[dict[str, Any]]:
    with tempfile.TemporaryDirectory(prefix="xsa-link-xray-") as temporary_directory:
        directory = Path(temporary_directory)
        os.chmod(directory, 0o700)
        path = directory / "config.json"
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(orjson.dumps(payload))
            handle.flush()
            os.fsync(handle.fileno())
        return [
            {
                "status": "valid" if result.valid else "invalid",
                "valid": result.valid,
                "binary": result.label,
                "version": result.version,
                "duration_ms": result.duration_ms,
                "error": result.error,
                "timed_out": result.timed_out,
            }
            for result in validate_config_file(path, binaries=binaries)
        ]


def _validation_status(item: LinkFileItem) -> str | None:
    if not item.validation:
        return None
    if all(record.get("valid") for record in item.validation):
        return "valid"
    return str(item.validation[0].get("status") or "invalid")


def _transport_summary(config: NormalizedConfiguration) -> tuple[str, str]:
    if config.hysteria2 is not None:
        obfs = config.hysteria2.obfuscation.type if config.hysteria2.obfuscation else "none"
        return "udp/quic", f"hysteria2-tls; obfs={obfs}"
    stream = _stream(config)
    return str(_record_value(stream.network) or "none"), str(
        _record_value(stream.security) or "none"
    )


def _hysteria2_link_markdown(
    config: NormalizedConfiguration,
    validation: list[dict[str, Any]],
) -> list[str]:
    hy2 = config.hysteria2
    if hy2 is None:
        return []
    tls = hy2.tls
    obfs = hy2.obfuscation
    quic = hy2.quic
    return [
        "#### Connection",
        "- Protocol: Hysteria 2",
        f"- Server: {hy2.server}",
        f"- Port: {hy2.port if hy2.port is not None else 'unavailable'}",
        f"- Multi-port: {hy2.multi_port or 'unavailable'}",
        f"- Authentication: {'present' if hy2.auth else 'absent'}",
        f"- Realm mode: {'yes' if hy2.realm else 'no'}",
        "",
        "#### Hysteria 2 TLS",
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
        "#### Obfuscation",
        _dump(obfs.model_dump(mode="json") if obfs else {}),
        "",
        "#### UDP Transport and Port Hopping",
        _dump(
            {
                "transport": hy2.transport.model_dump(mode="json") if hy2.transport else None,
                "port_set": hy2.port_set.model_dump(mode="json") if hy2.port_set else None,
            }
        ),
        "",
        "#### Hysteria 2 QUIC",
        _dump(quic.model_dump(mode="json") if quic else {}),
        "",
        "#### Congestion Control",
        _dump(hy2.congestion.model_dump(mode="json") if hy2.congestion else {}),
        "",
        "#### Bandwidth",
        _dump(hy2.bandwidth.model_dump(mode="json") if hy2.bandwidth else {}),
        "",
        "#### Resolver",
        _dump(hy2.resolver or {}),
        "",
        "#### Local Client Modes",
        _dump(hy2.local_modes),
        "",
        "#### Validation",
        _dump(validation or [{"status": "not_tested"}]),
        "",
        "#### Enrichment",
        "Not collected in this report slice.",
        "",
        "#### Availability",
        "Not tested.",
        "",
    ]


def _validate_hysteria2_port(netloc: str) -> None:
    authority = netloc.rsplit("@", 1)[-1]
    if authority.startswith("["):
        closing = authority.find("]")
        remainder = authority[closing + 1 :] if closing >= 0 else ""
        expression = remainder[1:] if remainder.startswith(":") else None
    elif ":" in authority:
        expression = authority.rsplit(":", 1)[1]
    else:
        expression = None
    if expression is None:
        return
    for part in expression.split(","):
        if not part:
            raise ValueError("invalid_port")
        if "-" in part:
            raw_start, raw_end = part.split("-", 1)
            start = _port_int(raw_start)
            end = _port_int(raw_end)
            if start > end:
                raise ValueError("invalid_port_range")
        else:
            _port_int(part)


def _port_int(value: str) -> int:
    try:
        port = int(value)
    except ValueError as exc:
        raise ValueError("invalid_port") from exc
    if port < 1 or port > 65535:
        raise ValueError("invalid_port")
    return port


def _stream(config: NormalizedConfiguration) -> StreamSettings:
    return config.stream_settings or StreamSettings()


def _dump(value: Any) -> str:
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False)
