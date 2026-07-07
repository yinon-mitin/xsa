from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from xray_subscription_analyzer.cli import app
from xray_subscription_analyzer.config import AppConfig
from xray_subscription_analyzer.detectors.formats import detect_payload
from xray_subscription_analyzer.link_files import inspect_link_file, parse_link_file
from xray_subscription_analyzer.validators.xray import XrayBinary, XrayValidationResult

runner = CliRunner()


def _vless_line(name: str = "Server-1", host: str = "server1.example.com") -> str:
    return (
        "vless://11111111-1111-4111-8111-111111111111@"
        f"{host}:443?type=xhttp&security=reality&encryption=none"
        "&sni=front.example.com&fp=chrome&pbk=PUBLIC_KEY&sid=abcd"
        f"&path=%2Fx#%E2%9C%93-{name}"
    )


def test_detector_recognizes_line_delimited_proxy_links() -> None:
    payload = f"# comment\n{_vless_line()}\r\n{_vless_line('Server-2', 'server2.example.com')}"

    detection = detect_payload(payload.encode("utf-8"))

    assert detection.detected_type == "line_delimited_proxy_links"


def test_parse_link_file_handles_bom_crlf_comments_duplicates_and_malformed(
    tmp_path: Path,
) -> None:
    path = tmp_path / "configs.txt"
    path.write_bytes(
        (
            "\ufeff# comment\r\n"
            "\r\n"
            f"  {_vless_line()}  \r\n"
            f"{_vless_line()}\n"
            "vless://not-a-uuid@server.example.com:443?type=tcp\n"
            "ftp://server.example.com:443\n"
            "vless://11111111-1111-4111-8111-111111111111@:443?type=tcp"
        ).encode()
    )

    result = parse_link_file(path, config=AppConfig())

    assert result.lines_read == 7
    assert result.comment_lines == 1
    assert result.empty_lines == 1
    assert result.parsed_links == 2
    assert result.malformed_links == 2
    assert result.unsupported_links == 1
    assert result.duplicate_links == 0

    analyzed = inspect_link_file(path, config=AppConfig(), deduplicate=True)

    assert analyzed.duplicate_links == 1
    assert any(group.kind == "same_endpoint" for group in analyzed.duplicate_groups)
    assert analyzed.items[2].configuration is not None
    assert analyzed.items[2].configuration.display_name == "✓-Server-1"
    assert analyzed.items[4].parse_error == "invalid_uuid"
    assert analyzed.items[5].parse_error == "unsupported_scheme"
    assert analyzed.items[6].parse_error == "missing_host"


def test_inspect_link_file_writes_markdown_jsonl_and_csv(tmp_path: Path) -> None:
    path = tmp_path / "configs.txt"
    path.write_text(
        "\n".join(
            [
                _vless_line(),
                _vless_line("Server-2", "server2.example.com").replace(
                    "type=xhttp", "type=grpc&serviceName=svc"
                ),
                "bad line",
            ]
        ),
        encoding="utf-8",
    )
    markdown = tmp_path / "report.md"
    jsonl = tmp_path / "report.jsonl"
    csv_path = tmp_path / "report.csv"

    inspect_link_file(path, config=AppConfig(), output=markdown, output_format="markdown")
    inspect_link_file(path, config=AppConfig(), output=jsonl, output_format="jsonl")
    inspect_link_file(path, config=AppConfig(), output=csv_path, output_format="csv")

    markdown_text = markdown.read_text(encoding="utf-8")
    assert "# Proxy Link File Analysis" in markdown_text
    assert "11111111-1111-4111-8111-111111111111" not in markdown_text
    jsonl_lines = [json.loads(line) for line in jsonl.read_text(encoding="utf-8").splitlines()]
    assert len(jsonl_lines) == 3
    assert jsonl_lines[0]["status"] == "parsed"
    assert jsonl_lines[2]["errors"] == ["unsupported_scheme"]
    with csv_path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert rows[0]["protocol"] == "vless"
    assert rows[0]["reality_public_key_present"] == "True"


def test_inspect_links_cli(tmp_path: Path) -> None:
    path = tmp_path / "configs.txt"
    output = tmp_path / "links.jsonl"
    path.write_text(_vless_line(), encoding="utf-8")

    result = runner.invoke(
        app,
        ["inspect-links", str(path), "--format", "jsonl", "--output", str(output)],
    )

    assert result.exit_code == 0
    assert output.is_file()
    assert "Parsed links: 1" in result.stdout


def test_oversized_line_is_structured_error(tmp_path: Path) -> None:
    path = tmp_path / "configs.txt"
    path.write_text(_vless_line() + "a" * 20, encoding="utf-8")
    config = AppConfig()
    config.link_files.maximum_line_length_bytes = 10

    result = parse_link_file(path, config=config)

    assert result.items[0].parse_error == "oversized_line"
    assert result.malformed_links == 1


def test_link_file_validation_records_xray_missing(tmp_path: Path) -> None:
    path = tmp_path / "configs.txt"
    path.write_text(_vless_line(), encoding="utf-8")

    result = inspect_link_file(path, config=AppConfig(), validate_xray=True, xray_binaries=[])

    assert result.items[0].validation == [{"status": "xray_missing", "valid": False}]


def test_link_file_validation_records_success(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "configs.txt"
    path.write_text(_vless_line(), encoding="utf-8")

    def fake_validate_config_file(
        config_path: Path,
        *,
        binaries: list[XrayBinary],
    ) -> list[XrayValidationResult]:
        assert config_path.name == "config.json"
        return [
            XrayValidationResult(
                config_path=str(config_path),
                binary=str(binaries[0].path),
                label=binaries[0].label,
                version="Xray test",
                valid=True,
                duration_ms=1.0,
                stdout="",
                stderr="",
            )
        ]

    monkeypatch.setattr(
        "xray_subscription_analyzer.link_files.validate_config_file",
        fake_validate_config_file,
    )

    result = inspect_link_file(
        path,
        config=AppConfig(),
        validate_xray=True,
        xray_binaries=[XrayBinary(path=tmp_path / "xray", label="test")],
    )

    assert result.items[0].validation[0]["status"] == "valid"
    assert result.items[0].validation[0]["version"] == "Xray test"
