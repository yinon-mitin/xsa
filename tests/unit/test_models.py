from __future__ import annotations

from xray_subscription_analyzer.models import (
    EvidenceRecord,
    EvidenceType,
    FieldState,
    MuxSettings,
    Provenance,
)


def test_mux_preserves_explicit_false_and_zero() -> None:
    provenance = Provenance(source="fixture", source_pointer="/outbounds/0/mux")
    mux = MuxSettings(
        present=True,
        enabled=EvidenceRecord(
            value=False,
            evidence_type=EvidenceType.OBSERVED,
            provenance=provenance,
        ),
        concurrency=EvidenceRecord(
            value=0,
            evidence_type=EvidenceType.OBSERVED,
            provenance=provenance,
        ),
        source_faithful={"enabled": False, "concurrency": 0},
    )

    dumped = mux.model_dump()

    assert dumped["enabled"]["value"] is False
    assert dumped["concurrency"]["value"] == 0
    assert dumped["source_faithful"] == {"enabled": False, "concurrency": 0}


def test_absence_is_distinct_from_null() -> None:
    provenance = Provenance(source="fixture")

    absent = EvidenceRecord(
        value=None,
        evidence_type=EvidenceType.UNAVAILABLE,
        provenance=provenance,
        state=FieldState.ABSENT,
    )
    explicit_null = EvidenceRecord(
        value=None,
        evidence_type=EvidenceType.OBSERVED,
        provenance=provenance,
        state=FieldState.NULL,
    )

    assert absent.state is FieldState.ABSENT
    assert explicit_null.state is FieldState.NULL
