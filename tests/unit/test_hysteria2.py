from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from xray_subscription_analyzer.artifacts import collect_source_artifacts
from xray_subscription_analyzer.cli import app
from xray_subscription_analyzer.config import AppConfig
from xray_subscription_analyzer.detectors.formats import detect_payload
from xray_subscription_analyzer.exporters.raw import RawExportMode, export_source_artifacts
from xray_subscription_analyzer.link_files import inspect_link_file
from xray_subscription_analyzer.logging import redact_value
from xray_subscription_analyzer.parsers.share_links import (
    parse_hysteria2_client_config,
    parse_hysteria2_link,
    parse_share_links,
)
from xray_subscription_analyzer.pipeline import inspect_input
from xray_subscription_analyzer.validators.xray import XrayBinary

runner = CliRunner()


def _hy2_link() -> str:
    return (
        "hy2://user%3Apass@example.net:443,5000-6000/?"
        "sni=front.example.com&insecure=0&pinSHA256=PIN"
        "&obfs=salamander&obfs-password=secret"
        "&minPacketSize=64&maxPacketSize=1200&up=100m&down=1gbps"
        "&unknownParam=value&unknownParam=second&empty="
        "#%E2%9C%93-HY2"
    )


def test_parse_hysteria2_uri_preserves_protocol_specific_fields() -> None:
    parsed = parse_hysteria2_link(_hy2_link())

    assert parsed.connection is not None
    assert parsed.connection.protocol == "hysteria2"
    assert parsed.stream_settings is None
    assert parsed.mux is None
    assert parsed.hysteria2 is not None
    assert parsed.hysteria2.host == "example.net"
    assert parsed.hysteria2.port == 443
    assert parsed.hysteria2.multi_port == "443,5000-6000"
    assert parsed.hysteria2.port_set is not None
    assert parsed.hysteria2.port_set.unique_port_count == 1002
    assert parsed.hysteria2.auth is not None
    assert parsed.hysteria2.auth.get_secret_value() == "user:pass"
    assert parsed.hysteria2.tls is not None
    assert parsed.hysteria2.tls.insecure is False
    assert parsed.hysteria2.tls.pin_sha256_present is True
    assert parsed.hysteria2.obfuscation is not None
    assert parsed.hysteria2.obfuscation.type == "salamander"
    assert parsed.hysteria2.obfuscation.password_present is True
    assert parsed.hysteria2.bandwidth is not None
    assert parsed.hysteria2.bandwidth.up is not None
    assert parsed.hysteria2.bandwidth.up.original == "100m"
    assert parsed.hysteria2.bandwidth.up.bits_per_second == 100_000_000
    assert parsed.hysteria2.unknown_fields["duplicate_query_parameters"] == ["unknownParam"]
    assert parsed.connection.source_display_name == "✓-HY2"


def test_parse_hysteria2_default_port_and_alias() -> None:
    parsed = parse_hysteria2_link("hysteria2://password@example.com/?sni=example.com#HY2")

    assert parsed.hysteria2 is not None
    assert parsed.hysteria2.port == 443
    assert parsed.hysteria2.port_omitted is True
    assert parsed.connection is not None
    assert parsed.connection.port == 443


def test_parse_hysteria2_client_yaml_shape() -> None:
    config = {
        "server": "edge.example.com:443",
        "auth": "secret",
        "tls": {
            "sni": "front.example.com",
            "insecure": False,
            "clientKey": "fixtures/client-key.pem",
        },
        "obfs": {"type": "gecko", "password": "obfs-secret"},
        "quic": {
            "initStreamReceiveWindow": 1024,
            "maxStreamReceiveWindow": 2048,
            "disablePathMTUDiscovery": True,
            "sockopts": {"bindInterface": "utun0"},
        },
        "congestion": {"type": "bbr", "bbr": {"profile": "mobile"}},
        "bandwidth": {"up": "100 mbps", "down": "1gbps"},
        "fastOpen": False,
        "lazy": True,
        "resolver": {"type": "https", "addr": "dns.example.com"},
        "socks5": {"listen": "127.0.0.1:1080", "password": "local-secret"},
        "futureField": [],
    }

    parsed = parse_hysteria2_client_config(config)

    assert parsed is not None
    assert parsed.connection is not None
    assert parsed.connection.protocol == "hysteria2"
    assert parsed.hysteria2 is not None
    assert parsed.hysteria2.quic is not None
    assert parsed.hysteria2.quic.sockopts == {"bindInterface": "utun0"}
    assert parsed.hysteria2.congestion is not None
    assert parsed.hysteria2.congestion.bbr_profile == "mobile"
    assert parsed.hysteria2.local_modes["socks5"]["password"] == "[REDACTED]"  # noqa: S105
    assert parsed.hysteria2.unknown_fields["futureField"] == []


def test_line_file_accepts_hysteria2_and_skips_xray_validation(tmp_path: Path) -> None:
    path = tmp_path / "links.txt"
    path.write_text(f"{_hy2_link()}\n", encoding="utf-8")

    result = inspect_link_file(
        path,
        config=AppConfig(),
        validate_xray=True,
        xray_binaries=[XrayBinary(path=tmp_path / "xray", label="test")],
    )

    assert result.parsed_links == 1
    item = result.items[0]
    assert item.configuration is not None
    assert item.configuration.hysteria2 is not None
    assert item.validation[0]["status"] == "unsupported_validator"
    assert item.validation[0]["validator"] == "xray"


def test_line_file_report_has_hysteria_sections_without_xray_sections(tmp_path: Path) -> None:
    path = tmp_path / "links.txt"
    output = tmp_path / "report.md"
    path.write_text(f"{_hy2_link()}\n", encoding="utf-8")

    inspect_link_file(path, config=AppConfig(), output=output, output_format="markdown")

    report = output.read_text(encoding="utf-8")
    assert "#### Hysteria 2 TLS" in report
    assert "#### UDP Transport and Port Hopping" in report
    assert "#### XHTTP" not in report
    assert "#### REALITY / TLS" not in report
    assert "user:pass" not in report
    assert "obfs-password=secret" not in report


@pytest.mark.asyncio
async def test_pipeline_parses_hysteria2_yaml_and_report(tmp_path: Path) -> None:
    path = tmp_path / "hy2.yaml"
    output = tmp_path / "report.md"
    path.write_text(
        """
server: edge.example.com:443
auth: secret
tls:
  sni: front.example.com
  insecure: false
obfs:
  type: salamander
  password: obfs-secret
""",
        encoding="utf-8",
    )

    report = await inspect_input(
        str(path),
        profile_name="generic",
        output=output,
        output_format="markdown",
        config=AppConfig(),
    )

    assert len(report.configurations) == 1
    assert report.configurations[0].hysteria2 is not None
    markdown = output.read_text(encoding="utf-8")
    assert "### Hysteria 2 TLS" in markdown
    assert "### REALITY / TLS" not in markdown
    assert "secret" not in markdown


@pytest.mark.asyncio
async def test_hysteria2_raw_export_preserves_source_and_reconstructs_config(
    tmp_path: Path,
) -> None:
    artifacts = await collect_source_artifacts(
        _hy2_link(),
        profile_name="generic",
        config=AppConfig(),
    )

    result = export_source_artifacts(
        artifacts,
        mode=RawExportMode.ALL,
        output_dir=tmp_path / "raw",
        include_sensitive=True,
        yes=True,
        config=AppConfig(),
    )

    source_item = result.output_dir / "source-items" / "001-source-item.txt"
    reconstructed = result.output_dir / "reconstructed-outbounds" / "001-configuration.json"
    manifest = json.loads((result.output_dir / "manifest.json").read_text())
    payload = json.loads(reconstructed.read_text(encoding="utf-8"))

    assert source_item.read_text(encoding="utf-8") == _hy2_link()
    assert (
        payload["_xsa_export_metadata"]["artifact_kind"] == "reconstructed_hysteria2_client_config"
    )
    assert payload["_xsa_export_metadata"]["fidelity"] == "reconstructed"
    assert payload["server"] == "example.net:443,5000-6000"
    assert payload["auth"] == "user:pass"
    assert payload["obfs"]["password"] == "secret"  # noqa: S105
    assert manifest["configurations"][0]["fidelity"] == "reconstructed"
    assert "example.net" not in "".join(path.name for path in result.files)


def test_hysteria2_detection_and_redaction() -> None:
    value = _hy2_link()

    assert detect_payload(value.encode()).detected_type == "line_delimited_proxy_links"
    assert parse_share_links(value)[0].hysteria2 is not None
    redacted = redact_value(value)
    assert redacted.startswith("hy2://[REDACTED]")
    assert "user%3Apass" not in redacted
    assert "obfs-password=secret" not in redacted


def test_hysteria2_export_cli_writes_reconstructed_yaml(tmp_path: Path) -> None:
    link_file = tmp_path / "links.txt"
    output_dir = tmp_path / "hy2"
    link_file.write_text(_hy2_link(), encoding="utf-8")

    result = runner.invoke(
        app,
        [
            "hysteria2",
            "export",
            str(link_file),
            "--include-sensitive",
            "--yes",
            "--output-dir",
            str(output_dir),
        ],
    )

    assert result.exit_code == 0
    manifest = json.loads((output_dir / "manifest.json").read_text(encoding="utf-8"))
    yaml_path = output_dir / "001-hysteria2-client.yaml"
    payload = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    assert manifest["artifact_kind"] == "reconstructed_hysteria2_client_config"
    assert manifest["configurations"][0]["fidelity"] == "reconstructed"
    assert payload["_xsa_export_metadata"]["fidelity"] == "reconstructed"
    assert payload["auth"] == "user:pass"
