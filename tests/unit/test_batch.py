from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
import respx
from httpx import Response
from typer.testing import CliRunner

from xray_subscription_analyzer.batch import (
    inspect_batch,
    inspect_batch_result,
    write_aggregate_report,
)
from xray_subscription_analyzer.cli import _collect_inspect_inputs, app
from xray_subscription_analyzer.config import AppConfig
from xray_subscription_analyzer.errors import ParsingError
from xray_subscription_analyzer.models import DetectionResult, InspectReport, SourceInput

runner = CliRunner()


def _sample_links() -> str:
    return Path("tests/sanitized_samples/live_vless_subscription.txt").read_text(encoding="utf-8")


def _empty_report(value: str) -> InspectReport:
    return InspectReport(
        source=SourceInput(kind="raw", display=value),
        detection=DetectionResult(detected_type="links", confidence=1.0),
    )


@pytest.mark.asyncio
@respx.mock
async def test_batch_partial_failure_duplicate_and_aggregate(tmp_path: Path) -> None:
    url = "https://subscription.example.com/token"
    bad_url = "https://subscription.example.com/missing"
    payload = base64.urlsafe_b64encode(_sample_links().encode("utf-8"))
    respx.get(url).mock(
        return_value=Response(200, content=payload, headers={"content-type": "text/plain"})
    )
    respx.get(bad_url).mock(return_value=Response(404, content=b"not found"))

    results = await inspect_batch(
        [url, bad_url, url],
        profile_name="generic",
        output_dir=tmp_path,
        output_format="markdown",
        config=AppConfig(),
        max_concurrency=2,
        debug_fields=True,
        strict_preservation=True,
    )
    aggregate = tmp_path / "aggregate.md"
    write_aggregate_report(results, output_path=aggregate)

    assert len(results) == 3
    assert results[0].report is not None
    assert results[1].error is not None
    assert results[2].duplicate_of == 0
    assert results[0].output_path is not None
    assert "token" not in results[0].output_path.name
    assert aggregate.is_file()
    text = aggregate.read_text(encoding="utf-8")
    assert "Aggregate Subscription Report" in text
    assert "duplicate of source 1" in text
    assert "vless" in text


def test_collect_inspect_inputs_from_file_and_arguments(tmp_path: Path) -> None:
    input_file = tmp_path / "inputs.txt"
    input_file.write_text("\nhttps://example.com/a\n\nhttps://example.com/b\n", encoding="utf-8")

    values = _collect_inspect_inputs(["https://example.com/c"], input_file=input_file, stdin=False)

    assert values == [
        "https://example.com/c",
        "https://example.com/a",
        "https://example.com/b",
    ]


@respx.mock
def test_cli_batch_writes_aggregate_report(tmp_path: Path) -> None:
    url1 = "https://subscription.example.com/one"
    url2 = "https://subscription.example.com/two"
    payload = base64.urlsafe_b64encode(_sample_links().encode("utf-8"))
    respx.get(url1).mock(
        return_value=Response(200, content=payload, headers={"content-type": "text/plain"})
    )
    respx.get(url2).mock(
        return_value=Response(200, content=payload, headers={"content-type": "text/plain"})
    )

    result = runner.invoke(
        app,
        [
            "inspect",
            url1,
            url2,
            "--output-dir",
            str(tmp_path),
            "--aggregate-report",
        ],
    )

    assert result.exit_code == 0
    assert (tmp_path / "aggregate.md").is_file()
    assert "subscription.example.com/[REDACTED]" in result.stdout
    assert "one" not in result.stdout
    assert "two" not in result.stdout


def test_aggregate_json_shape(tmp_path: Path) -> None:
    path = tmp_path / "aggregate.json"

    write_aggregate_report([], output_path=path)

    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["sources"] == []
    assert data["comparison"]["protocols"] == []


@pytest.mark.asyncio
async def test_batch_result_forwards_enrichment_and_active_options(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, object]] = []

    async def fake_inspect_input(value: str, **kwargs: object) -> InspectReport:
        calls.append(kwargs)
        if value == "bad":
            raise ParsingError("bad input")
        return _empty_report(value)

    monkeypatch.setattr("xray_subscription_analyzer.batch.inspect_input", fake_inspect_input)

    result = await inspect_batch_result(
        ["good", "bad", "good"],
        profile_name="generic",
        output_dir=tmp_path,
        output_format="markdown",
        config=AppConfig(),
        max_concurrency=2,
        debug_fields=True,
        strict_preservation=True,
        enrich_dns=True,
        dns_resolvers=["system"],
        compare_dns_resolvers=True,
        refresh_cache=True,
        allow_stale_cache=True,
        enrich_network=True,
        check_reachability=True,
        latency_samples=3,
    )

    assert result.succeeded == 2
    assert result.failed == 1
    assert result.exit_status != 0
    assert result.sources[2].duplicate_of == 0
    assert any(finding.title == "Duplicate inputs" for finding in result.aggregate_findings)
    assert any(finding.title == "Partial batch failure" for finding in result.aggregate_findings)
    assert all(call["enrich_dns"] is True for call in calls)
    assert all(call["dns_resolvers"] == ["system"] for call in calls)
    assert all(call["compare_dns_resolvers"] is True for call in calls)
    assert all(call["refresh_cache"] is True for call in calls)
    assert all(call["allow_stale_cache"] is True for call in calls)
    assert all(call["enrich_network"] is True for call in calls)
    assert all(call["check_reachability"] is True for call in calls)
    assert all(call["latency_samples"] == 3 for call in calls)
