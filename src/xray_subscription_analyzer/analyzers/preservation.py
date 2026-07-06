"""Field-preservation diagnostics."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from xray_subscription_analyzer.models import (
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
        if item.mux is not None:
            records.append(
                FieldPreservationRecord(
                    source_pointer=f"{base}/mux",
                    parser_field="parsed.mux",
                    normalized_field="normalized.mux" if normal else None,
                    report_field=f"report.configurations[{index}].transport.mux"
                    if normal
                    else None,
                    status=PreservationStatus.PRESERVED
                    if normal
                    else PreservationStatus.TRANSFORMED,
                )
            )
        for field in item.unknown_fields:
            records.append(
                FieldPreservationRecord(
                    source_pointer=field.source_path,
                    parser_field="parsed.unknown_fields",
                    normalized_field="normalized.unknown_fields" if normal else None,
                    report_field="report.unknown_fields" if normal else None,
                    status=PreservationStatus.PRESERVED,
                )
            )
        if item.action == "unsupported":
            records.append(
                FieldPreservationRecord(
                    source_pointer=f"{base}/protocol",
                    parser_field="parsed.action",
                    normalized_field=None,
                    report_field="report.non_proxy_outbounds",
                    status=PreservationStatus.UNSUPPORTED,
                    note=(
                        "Unsupported outbound protocol is preserved as an action, "
                        "not a proxy endpoint."
                    ),
                )
            )
        elif item.action != "proxy":
            records.append(
                FieldPreservationRecord(
                    source_pointer=f"{base}/protocol",
                    parser_field="parsed.action",
                    normalized_field=None,
                    report_field="report.non_proxy_outbounds",
                    status=PreservationStatus.TRANSFORMED,
                    note=f"Outbound classified as {item.action} action.",
                )
            )
    if report:
        for field in report.unknown_fields:
            records.append(
                FieldPreservationRecord(
                    source_pointer=field.source_path,
                    parser_field="parsed.root_unknown_fields",
                    normalized_field=None,
                    report_field="report.unknown_fields",
                    status=PreservationStatus.PRESERVED,
                )
            )
    return _deduplicate(records)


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
        return FieldPreservationRecord(
            source_pointer=pointer,
            parser_field=_parser_field(pointer, item),
            normalized_field=_normalized_field(pointer, normal),
            report_field=_report_field(pointer, normal),
            status=PreservationStatus.REDACTED,
            note="Sensitive field is present but redacted.",
        )
    status = PreservationStatus.PRESERVED if normal is not None else PreservationStatus.TRANSFORMED
    if pointer.endswith(("/scheme", "/protocol", "/tag")) or "/query/type" in pointer:
        status = PreservationStatus.TRANSFORMED
    return FieldPreservationRecord(
        source_pointer=pointer,
        parser_field=_parser_field(pointer, item),
        normalized_field=_normalized_field(pointer, normal),
        report_field=_report_field(pointer, normal),
        status=status,
        note=_explicit_value_note(value),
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
    return None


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
