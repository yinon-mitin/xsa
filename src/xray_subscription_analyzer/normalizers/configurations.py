"""Normalize parsed configurations into reportable models."""

from __future__ import annotations

from xray_subscription_analyzer.models import (
    Endpoint,
    EvidenceRecord,
    EvidenceType,
    FieldState,
    NormalizedConfiguration,
    ParsedConfiguration,
    Provenance,
)
from xray_subscription_analyzer.security.sanitize import sanitize_source_structure


def normalize_configurations(parsed: list[ParsedConfiguration]) -> list[NormalizedConfiguration]:
    """Normalize only proxy-capable configurations into endpoint configurations."""

    normalized: list[NormalizedConfiguration] = []
    for item in parsed:
        if item.action != "proxy" or item.connection is None:
            continue
        endpoints: list[Endpoint] = []
        if item.connection.address and item.connection.port:
            endpoints.append(
                Endpoint(
                    host=item.connection.address,
                    port=item.connection.port,
                    protocol=item.connection.protocol,
                    evidence=EvidenceRecord(
                        value={"host": item.connection.address, "port": item.connection.port},
                        evidence_type=EvidenceType.OBSERVED,
                        provenance=Provenance(
                            source=item.parser_name,
                            source_pointer=item.source_pointer,
                            parser=item.parser_name,
                        ),
                        state=FieldState.VALUE,
                    ),
                )
            )
        normalized.append(
            NormalizedConfiguration(
                display_name=item.connection.source_display_name,
                connection=item.connection,
                source_faithful={
                    **sanitize_source_structure(item.source_faithful),
                    "_source_pointer": item.source_pointer,
                },
                stream_settings=item.stream_settings,
                mux=item.mux,
                hysteria2=item.hysteria2,
                endpoints=endpoints,
                unknown_fields=item.unknown_fields,
                action=item.action,
            )
        )
    return normalized
