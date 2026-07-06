"""Field-preservation diagnostics."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from xray_subscription_analyzer.models import (
    FieldCoverageSummary,
    FieldPreservationRecord,
    InspectReport,
    NormalizedConfiguration,
    ParsedConfiguration,
    PreservationStatus,
)

REDACTED_POINTER_PARTS = {
    "id",
    "uuid",
    "password",
    "pass",
    "passwd",
    "email",
    "pbk",
    "publicKey",
    "shortId",
    "sid",
    "authorization",
    "cookie",
}


def build_preservation_diagnostics(
    *,
    parsed: list[ParsedConfiguration],
    normalized: list[NormalizedConfiguration],
    report: InspectReport | None = None,
) -> list[FieldPreservationRecord]:
    """Map parser source fields through normalization and report rendering."""

    records: list[FieldPreservationRecord] = []
    normalized_by_pointer = {
        config.source_faithful.get("_source_pointer", f"/normalized/{index}"): config
        for index, config in enumerate(normalized)
    }
    for index, item in enumerate(parsed):
        base = item.source_pointer or f"/parsed/{index}"
        normal = normalized_by_pointer.get(base)
        for pointer, value in _flatten(item.source_faithful, base):
            records.append(_record_for_pointer(pointer, value, item, normal))
        if normal and normal.stream_settings and normal.stream_settings.xhttp_settings:
            for pointer, value in _flatten(
                normal.stream_settings.xhttp_settings,
                f"{base}/streamSettings/xhttpSettings",
            ):
                records.append(
                    _make_record(
                        source_pointer=pointer,
                        source_value=value,
                        parser_target="parsed.stream_settings.xhttp_settings",
                        normalized_target="normalized.stream_settings.xhttp_settings",
                        report_target="report.configurations[].transport.xhttpSettings",
                        status=PreservationStatus.PRESERVED,
                        transformation="nested XHTTP JSON decoded while preserving original string",
                        note=_explicit_value_note(value),
                    )
                )
        if item.mux is not None:
            records.append(
                _make_record(
                    source_pointer=f"{base}/mux",
                    source_value=item.mux.source_faithful,
                    parser_target="parsed.mux",
                    normalized_target="normalized.mux" if normal else None,
                    report_target=f"report.configurations[{index}].transport.mux"
                    if normal
                    else None,
                    status=PreservationStatus.PRESERVED
                    if normal
                    else PreservationStatus.TRANSFORMED,
                )
            )
        for field in item.unknown_fields:
            records.append(
                _make_record(
                    source_pointer=field.source_path,
                    source_value=field.value,
                    parser_target="parsed.unknown_fields",
                    normalized_target="normalized.unknown_fields" if normal else None,
                    report_target="report.unknown_fields" if normal else None,
                    status=PreservationStatus.PRESERVED,
                    transformation="unknown field preserved without schema coercion",
                )
            )
        if item.action == "unsupported":
            records.append(
                _make_record(
                    source_pointer=f"{base}/protocol",
                    source_value=item.source_faithful.get("protocol"),
                    parser_target="parsed.action",
                    normalized_target=None,
                    report_target="report.non_proxy_outbounds",
                    status=PreservationStatus.UNSUPPORTED,
                    unsupported_reason="unsupported outbound protocol",
                    note=(
                        "Unsupported outbound protocol is preserved as an action, "
                        "not a proxy endpoint."
                    ),
                )
            )
        elif item.action != "proxy":
            records.append(
                _make_record(
                    source_pointer=f"{base}/protocol",
                    source_value=item.source_faithful.get("protocol"),
                    parser_target="parsed.action",
                    normalized_target=None,
                    report_target="report.non_proxy_outbounds",
                    status=PreservationStatus.TRANSFORMED,
                    transformation="proxy outbound classified as action outbound",
                    note=f"Outbound classified as {item.action} action.",
                )
            )
    if report:
        if report.dns_policy:
            for pointer, value in _flatten(report.dns_policy.source_faithful, "/dns"):
                records.append(
                    _policy_record(
                        pointer=pointer,
                        value=value,
                        parser_target="parsed.dns_policy.source_faithful",
                        normalized_target="report.dns_policy.source_faithful",
                        report_target="report.dns_policy",
                    )
                )
        if report.routing_policy:
            for pointer, value in _flatten(report.routing_policy.source_faithful, "/routing"):
                records.append(
                    _policy_record(
                        pointer=pointer,
                        value=value,
                        parser_target="parsed.routing_policy.source_faithful",
                        normalized_target="report.routing_policy.source_faithful",
                        report_target="report.routing_policy",
                    )
                )
        for field in report.unknown_fields:
            records.append(
                _make_record(
                    source_pointer=field.source_path,
                    source_value=field.value,
                    parser_target="parsed.root_unknown_fields",
                    normalized_target=None,
                    report_target="report.unknown_fields",
                    status=PreservationStatus.PRESERVED,
                    transformation="unknown field preserved without schema coercion",
                )
            )
    return _deduplicate(records)


def summarize_preservation(records: Iterable[FieldPreservationRecord]) -> FieldCoverageSummary:
    """Summarize field-preservation diagnostics."""

    materialized = list(records)
    total = len(materialized)
    preserved = sum(1 for record in materialized if record.status == PreservationStatus.PRESERVED)
    transformed = sum(
        1 for record in materialized if record.status == PreservationStatus.TRANSFORMED
    )
    redacted = sum(1 for record in materialized if record.status == PreservationStatus.REDACTED)
    unsupported = sum(
        1 for record in materialized if record.status == PreservationStatus.UNSUPPORTED
    )
    dropped = sum(1 for record in materialized if record.status == PreservationStatus.DROPPED)
    covered = preserved + transformed + redacted + unsupported
    coverage = (covered / total * 100.0) if total else 100.0
    return FieldCoverageSummary(
        total_source_fields=total,
        preserved=preserved,
        transformed=transformed,
        redacted=redacted,
        unsupported=unsupported,
        dropped=dropped,
        coverage_percentage=round(coverage, 2),
    )


def has_dropped_fields(records: Iterable[FieldPreservationRecord]) -> bool:
    """Return whether diagnostics contain a dropped field."""

    return any(record.status == PreservationStatus.DROPPED for record in records)


def _record_for_pointer(
    pointer: str,
    value: Any,
    item: ParsedConfiguration,
    normal: NormalizedConfiguration | None,
) -> FieldPreservationRecord:
    if _is_redacted_pointer(pointer):
        return _make_record(
            source_pointer=pointer,
            source_value=value,
            parser_target=_parser_field(pointer, item),
            normalized_target=_normalized_field(pointer, normal),
            report_target=_report_field(pointer, normal),
            status=PreservationStatus.REDACTED,
            redaction_reason="credential or identity-bearing field",
            note="Sensitive field is present but redacted.",
        )
    status = PreservationStatus.PRESERVED if normal is not None else PreservationStatus.TRANSFORMED
    transformation: str | None = None
    if pointer.endswith(("/scheme", "/protocol", "/tag")) or "/query/type" in pointer:
        status = PreservationStatus.TRANSFORMED
        transformation = "source representation mapped into normalized typed fields"
    return _make_record(
        source_pointer=pointer,
        source_value=value,
        parser_target=_parser_field(pointer, item),
        normalized_target=_normalized_field(pointer, normal),
        report_target=_report_field(pointer, normal),
        status=status,
        transformation=transformation,
        note=_explicit_value_note(value),
    )


def _policy_record(
    *,
    pointer: str,
    value: Any,
    parser_target: str,
    normalized_target: str,
    report_target: str,
) -> FieldPreservationRecord:
    note = _explicit_value_note(value)
    if pointer.startswith("/dns/servers"):
        note = "DNS server order preserved."
    elif pointer.startswith("/routing/rules"):
        note = "Routing rule order preserved."
    return _make_record(
        source_pointer=pointer,
        source_value=value,
        parser_target=parser_target,
        normalized_target=normalized_target,
        report_target=report_target,
        status=PreservationStatus.PRESERVED,
        note=note,
    )


def _make_record(
    *,
    source_pointer: str,
    source_value: Any = None,
    parser_target: str | None,
    normalized_target: str | None,
    report_target: str | None,
    status: PreservationStatus,
    transformation: str | None = None,
    redaction_reason: str | None = None,
    unsupported_reason: str | None = None,
    note: str | None = None,
) -> FieldPreservationRecord:
    return FieldPreservationRecord(
        source_pointer=source_pointer,
        source_json_pointer=source_pointer,
        source_value_type=_value_type(source_value),
        source_value_present=True,
        parser_field=parser_target,
        parser_target=parser_target,
        normalized_field=normalized_target,
        normalized_target=normalized_target,
        report_field=report_target,
        report_target=report_target,
        status=status,
        transformation=transformation,
        redaction_reason=redaction_reason,
        unsupported_reason=unsupported_reason,
        note=note,
    )


def _parser_field(pointer: str, item: ParsedConfiguration) -> str:
    if "/streamSettings" in pointer or "/query/" in pointer:
        return "parsed.stream_settings.source_faithful"
    if pointer.endswith("/mux") or "/mux/" in pointer:
        return "parsed.mux.source_faithful"
    if pointer.endswith("/settings") or "/settings/" in pointer:
        return "parsed.source_faithful.settings"
    return f"parsed[{item.parser_name}].source_faithful"


def _normalized_field(pointer: str, normal: NormalizedConfiguration | None) -> str | None:
    if normal is None:
        return None
    if "/streamSettings" in pointer or "/query/" in pointer:
        return "normalized.stream_settings.source_faithful"
    if pointer.endswith("/mux") or "/mux/" in pointer:
        return "normalized.mux.source_faithful"
    if pointer.endswith("/settings") or "/settings/" in pointer:
        return "normalized.source_faithful.settings"
    return "normalized.source_faithful"


def _report_field(pointer: str, normal: NormalizedConfiguration | None) -> str | None:
    if normal is None:
        return "report.non_proxy_outbounds"
    if "/streamSettings" in pointer or "/query/" in pointer:
        return "report.configurations[].transport.streamSettings"
    if pointer.endswith("/mux") or "/mux/" in pointer:
        return "report.configurations[].transport.mux"
    return "report.configurations[].source_faithful"


def _flatten(value: Any, base: str) -> Iterable[tuple[str, Any]]:
    if isinstance(value, dict):
        if not value:
            yield base, value
        for key, item in value.items():
            if key == "_source_pointer":
                continue
            yield from _flatten(item, f"{base}/{_escape_pointer(str(key))}")
        return
    if isinstance(value, list):
        if not value:
            yield base, value
        for index, item in enumerate(value):
            yield from _flatten(item, f"{base}/{index}")
        return
    yield base, value


def _escape_pointer(value: str) -> str:
    return value.replace("~", "~0").replace("/", "~1")


def _is_redacted_pointer(pointer: str) -> bool:
    parts = {part.replace("~1", "/").replace("~0", "~") for part in pointer.split("/")}
    return bool(parts & REDACTED_POINTER_PARTS)


def _explicit_value_note(value: Any) -> str | None:
    if value is False:
        return "Explicit false preserved."
    if value == 0 and not isinstance(value, bool):
        return "Explicit zero preserved."
    if value == "":
        return "Explicit empty string preserved."
    if value == {}:
        return "Explicit empty object preserved."
    if value == []:
        return "Explicit empty array preserved."
    if isinstance(value, dict):
        return "Nested dictionary structure preserved."
    if isinstance(value, list):
        return "List order preserved."
    if isinstance(value, str) and _looks_like_range(value):
        return "String range preserved without numeric coercion."
    return None


def _value_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    return type(value).__name__


def _looks_like_range(value: str) -> bool:
    left, separator, right = value.partition("-")
    return bool(separator and left.isdigit() and right.isdigit())


def _deduplicate(records: list[FieldPreservationRecord]) -> list[FieldPreservationRecord]:
    seen: set[tuple[str, str]] = set()
    result: list[FieldPreservationRecord] = []
    for record in records:
        key = (record.source_pointer, record.status.value)
        if key in seen:
            continue
        seen.add(key)
        result.append(record)
    return result
