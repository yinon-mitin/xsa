from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from xray_subscription_analyzer.config import AppConfig
from xray_subscription_analyzer.link_files import inspect_link_file
from xray_subscription_analyzer.models import ValidationContext
from xray_subscription_analyzer.normalizers.configurations import normalize_configurations
from xray_subscription_analyzer.parsers.share_links import (
    parse_hysteria2_client_config,
    parse_hysteria2_link,
)
from xray_subscription_analyzer.pipeline import inspect_input
from xray_subscription_analyzer.validators.hysteria2 import (
    Hysteria2Validator,
    build_hysteria2_client_config,
    configured_binaries,
)
from xray_subscription_analyzer.validators.protocol import (
    ValidatorRegistry,
    validate_configurations,
)
from xray_subscription_analyzer.validators.xray import XrayBinary, XrayValidationResult


def _configuration() -> Any:
    parsed = parse_hysteria2_link(
        "hy2://user%3Apass@example.net:443,5000-6000/?"
        "sni=front.example.com&insecure=0&pinSHA256=PIN"
        "&obfs=salamander&obfs-password=secret&up=100m#HY2"
    )
    return normalize_configurations([parsed])[0]


def _vless_configuration() -> Any:
    from xray_subscription_analyzer.parsers.share_links import parse_vless_link

    parsed = parse_vless_link(
        "vless://11111111-1111-4111-8111-111111111111@"
        "server.example.com:443?type=tcp&security=tls#VLESS"
    )
    return normalize_configurations([parsed])[0]


def _vless_link() -> str:
    return (
        "vless://11111111-1111-4111-8111-111111111111@"
        "server.example.com:443?type=tcp&security=tls#VLESS"
    )


def test_build_hysteria2_validation_config_uses_official_obfs_selector() -> None:
    payload = build_hysteria2_client_config(_configuration(), include_local_mode=True)

    assert payload["server"] == "example.net:443,5000-6000"
    assert payload["auth"] == "user:pass"
    assert payload["tls"]["insecure"] is False
    assert payload["tls"]["pinSHA256"] == "PIN"
    assert payload["obfs"]["type"] == "salamander"
    assert payload["obfs"]["salamander"]["password"] == "secret"  # noqa: S105
    assert payload["bandwidth"]["up"] == "100m"
    assert payload["socks5"]["listen"] == "127.0.0.1:0"


def test_build_hysteria2_config_brackets_ipv6() -> None:
    parsed = parse_hysteria2_link("hy2://p@[2001:db8::1]:443/?sni=front.example.com")
    config = normalize_configurations([parsed])[0]

    payload = build_hysteria2_client_config(config, include_local_mode=False)

    assert payload["server"] == "[2001:db8::1]:443"
    assert "socks5" not in payload


def test_build_hysteria2_config_includes_optional_tuning() -> None:
    parsed = parse_hysteria2_client_config(
        {
            "server": "example.com:443",
            "auth": "secret",
            "tls": {"sni": "front.example.com", "clientKey": "client.key"},
            "transport": {"type": "udp", "udp": {"hopInterval": "30s"}},
            "quic": {
                "initStreamReceiveWindow": 1,
                "maxStreamReceiveWindow": 2,
                "initConnReceiveWindow": 3,
                "maxConnReceiveWindow": 4,
                "maxIdleTimeout": "30s",
                "keepAlivePeriod": "10s",
                "disablePathMTUDiscovery": False,
                "sockopts": {"fwmark": 1234},
            },
            "bandwidth": {"down": "1gbps"},
            "fastOpen": False,
            "lazy": True,
            "resolver": {"type": "udp", "addr": "resolver.example.com"},
        }
    )
    assert parsed is not None
    config = normalize_configurations([parsed])[0]

    payload = build_hysteria2_client_config(config, include_local_mode=True)

    assert payload["tls"]["clientKey"] == "client.key"
    assert payload["transport"]["udp"]["hopInterval"] == "30s"
    assert payload["quic"]["sockopts"] == {"fwmark": 1234}
    assert payload["bandwidth"]["down"] == "1gbps"
    assert payload["fastOpen"] is False
    assert payload["lazy"] is True
    assert payload["resolver"]["addr"] == "resolver.example.com"


def test_hysteria_configured_binary_rejects_invalid_paths(tmp_path: Path) -> None:
    directory = tmp_path / "bin-dir"
    directory.mkdir()
    not_executable = tmp_path / "hysteria"
    not_executable.write_text("#!/bin/sh\n")

    with pytest.raises(ValueError, match="directory"):
        configured_binaries([directory])
    with pytest.raises(ValueError, match="not executable"):
        configured_binaries([not_executable])
    with pytest.raises(ValueError, match="does not exist"):
        configured_binaries([tmp_path / "missing"])
    symlink = tmp_path / "hysteria-link"
    symlink.symlink_to(not_executable)
    with pytest.raises(ValueError, match="Symlinked"):
        configured_binaries([symlink])


@pytest.mark.asyncio
async def test_hysteria_validator_missing_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("shutil.which", lambda _name: None)

    result = await Hysteria2Validator(config=AppConfig()).validate(
        _configuration(),
        ValidationContext(timeout_seconds=1),
    )

    assert result.state == "validator_missing"
    assert result.generated_config_label == "generated_validation_unavailable"


@pytest.mark.asyncio
async def test_hysteria_validator_rejects_wrong_protocol() -> None:
    result = await Hysteria2Validator(config=AppConfig()).validate(
        _vless_configuration(),
        ValidationContext(timeout_seconds=1),
    )

    assert result.state == "validator_unsupported"
    assert result.error == "Configuration is not Hysteria 2."


@pytest.mark.asyncio
async def test_hysteria_validator_success_and_redaction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    binary = tmp_path / "hysteria"
    binary.write_text("#!/bin/sh\n")
    binary.chmod(0o700)
    calls: list[list[str]] = []

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        if args[1] == "version":
            return subprocess.CompletedProcess(args, 0, stdout="Hysteria 2.6.0\n", stderr="")
        return subprocess.CompletedProcess(
            args,
            0,
            stdout="valid user:pass obfs-password=secret",
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = await Hysteria2Validator(config=AppConfig(), binary_paths=[binary]).validate(
        _configuration(),
        ValidationContext(timeout_seconds=1),
    )

    assert calls[1][:3] == [str(binary.resolve()), "client", "--config"]
    assert calls[1][-1] == "--dry-run"
    assert result.state == "valid"
    assert result.valid is True
    assert result.version == "Hysteria 2.6.0"
    assert result.generated_config_label == "generated_validated"
    assert "user:pass" not in result.stdout
    assert "secret" not in result.stdout


@pytest.mark.asyncio
async def test_hysteria_validator_unsupported_command(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    binary = tmp_path / "hysteria"
    binary.write_text("#!/bin/sh\n")
    binary.chmod(0o700)

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if args[1] == "version":
            return subprocess.CompletedProcess(args, 0, stdout="Hysteria 2.6.0\n", stderr="")
        return subprocess.CompletedProcess(args, 1, stdout="", stderr="unknown flag: --dry-run")

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = await Hysteria2Validator(config=AppConfig(), binary_paths=[binary]).validate(
        _configuration(),
        ValidationContext(timeout_seconds=1),
    )

    assert result.state == "validator_unsupported"
    assert result.valid is None
    assert result.diagnostic_category == "unsupported_command"


@pytest.mark.asyncio
async def test_hysteria_validator_invalid_config(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    binary = tmp_path / "hysteria"
    binary.write_text("#!/bin/sh\n")
    binary.chmod(0o700)

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if args[1] == "version":
            return subprocess.CompletedProcess(args, 0, stdout="Hysteria 2.6.0\n", stderr="")
        return subprocess.CompletedProcess(args, 1, stdout="", stderr="invalid auth user:pass")

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = await Hysteria2Validator(config=AppConfig(), binary_paths=[binary]).validate(
        _configuration(),
        ValidationContext(timeout_seconds=1),
    )

    assert result.state == "invalid"
    assert result.valid is False
    assert "user:pass" not in result.stderr


@pytest.mark.asyncio
async def test_hysteria_validator_execution_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    binary = tmp_path / "hysteria"
    binary.write_text("#!/bin/sh\n")
    binary.chmod(0o700)

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if args[1] == "version":
            return subprocess.CompletedProcess(args, 0, stdout="Hysteria 2.6.0\n", stderr="")
        raise OSError("boom")

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = await Hysteria2Validator(config=AppConfig(), binary_paths=[binary]).validate(
        _configuration(),
        ValidationContext(timeout_seconds=1),
    )

    assert result.state == "execution_failed"
    assert result.error == "OSError"


@pytest.mark.asyncio
async def test_hysteria_validator_detect_version_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    binary = tmp_path / "hysteria"
    binary.write_text("#!/bin/sh\n")
    binary.chmod(0o700)
    calls: list[list[str]] = []

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        if args[1] == "version":
            raise OSError("no version command")
        return subprocess.CompletedProcess(args, 0, stdout="Hysteria 2.6.1\n", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    availability = await Hysteria2Validator(config=AppConfig(), binary_paths=[binary]).detect()

    assert calls[1] == [str(binary.resolve()), "--version"]
    assert availability.version == "Hysteria 2.6.1"


@pytest.mark.asyncio
async def test_hysteria_validator_timeout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    binary = tmp_path / "hysteria"
    binary.write_text("#!/bin/sh\n")
    binary.chmod(0o700)

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if args[1] == "version":
            return subprocess.CompletedProcess(args, 0, stdout="Hysteria 2.6.0\n", stderr="")
        raise subprocess.TimeoutExpired(args, timeout=1, output=b"user:pass", stderr=b"secret")

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = await Hysteria2Validator(config=AppConfig(), binary_paths=[binary]).validate(
        _configuration(),
        ValidationContext(timeout_seconds=1),
    )

    assert result.state == "timeout"
    assert result.valid is False
    assert "user:pass" not in result.stdout
    assert "secret" not in result.stderr


@pytest.mark.asyncio
async def test_validator_registry_dispatches_by_protocol(tmp_path: Path) -> None:
    binary = tmp_path / "hysteria"
    binary.write_text("#!/bin/sh\n")
    binary.chmod(0o700)
    registry = ValidatorRegistry(config=AppConfig(), hysteria2_binary_paths=[binary])

    validator = registry.get_for_protocol("hysteria2")
    xray_validator = registry.get_for_protocol("vless")

    assert validator is not None
    assert validator.name == "official-hysteria"
    assert xray_validator is not None
    assert xray_validator.name == "xray-core"


@pytest.mark.asyncio
async def test_xray_registry_validation_generates_and_validates_config(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "links.txt"
    path.write_text(_vless_link(), encoding="utf-8")
    seen: dict[str, Any] = {}

    monkeypatch.setattr(
        "xray_subscription_analyzer.validators.xray.configured_binaries",
        lambda: [XrayBinary(path=tmp_path / "xray", label="mock")],
    )
    monkeypatch.setattr(
        "xray_subscription_analyzer.validators.xray.detect_version",
        lambda _binary: "Xray mock",
    )

    def fake_validate_config_file(
        config_path: Path,
        *,
        binaries: list[XrayBinary],
        timeout_seconds: float = 10.0,
    ) -> list[XrayValidationResult]:
        _ = timeout_seconds
        payload = json.loads(config_path.read_text(encoding="utf-8"))
        seen["payload"] = payload
        return [
            XrayValidationResult(
                config_path=str(config_path),
                binary=str(binaries[0].path),
                label=binaries[0].label,
                version="Xray mock",
                valid=True,
                duration_ms=1.0,
                stdout="",
                stderr="",
            )
        ]

    monkeypatch.setattr(
        "xray_subscription_analyzer.validators.xray.validate_config_file",
        fake_validate_config_file,
    )

    report = await inspect_input(
        str(path),
        profile_name="generic",
        output=tmp_path / "report.json",
        output_format="json",
        config=AppConfig(),
        validate_protocols=True,
    )

    assert report.validation[0].validator == "xray-core"
    assert report.validation[0].state == "valid"
    assert report.validation[0].generated_config_label == "generated_validated"
    payload = seen["payload"]
    assert payload["outbounds"][0]["protocol"] == "vless"
    assert payload["outbounds"][1]["protocol"] == "freedom"
    assert payload["outbounds"][2]["protocol"] == "blackhole"


@pytest.mark.asyncio
async def test_xray_registry_validation_reports_generation_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "xray_subscription_analyzer.validators.xray.configured_binaries",
        lambda: [XrayBinary(path=tmp_path / "xray", label="mock")],
    )
    monkeypatch.setattr(
        "xray_subscription_analyzer.validators.xray.detect_version",
        lambda _binary: "Xray mock",
    )

    results = await validate_configurations(
        [_vless_configuration()],
        registry=ValidatorRegistry(config=AppConfig()),
    )

    assert results[0].state == "generated_config_failed"
    assert results[0].valid is False


@pytest.mark.asyncio
async def test_validate_configurations_filters_protocol(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("shutil.which", lambda _name: None)
    config = _configuration()

    results = await validate_configurations(
        [config],
        registry=ValidatorRegistry(config=AppConfig()),
        protocol="hysteria2",
    )

    assert len(results) == 1
    assert results[0].protocol == "hysteria2"
    assert results[0].state == "validator_missing"


@pytest.mark.asyncio
async def test_inspect_validate_writes_separate_validation_section(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("shutil.which", lambda _name: None)
    output = tmp_path / "report.json"

    report = await inspect_input(
        "hysteria2://password@example.com/?sni=front.example.com#HY2",
        profile_name="generic",
        output=output,
        output_format="json",
        config=AppConfig(),
        validate_protocols=True,
    )

    assert report.validation
    assert report.validation[0].state == "validator_missing"
    text = output.read_text(encoding="utf-8")
    assert "validator_missing" in text
    assert "hysteria2://password" not in text
    assert "password@example.com" not in text


def test_inspect_links_validate_dispatches_hysteria_protocol(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("shutil.which", lambda _name: None)
    path = tmp_path / "links.txt"
    path.write_text(
        "\n".join(
            [
                "hysteria2://password@example.com/?sni=front.example.com#HY2",
                (
                    "vless://11111111-1111-4111-8111-111111111111@"
                    "server.example.com:443?type=tcp&security=tls#VLESS"
                ),
            ]
        ),
        encoding="utf-8",
    )

    result = inspect_link_file(path, config=AppConfig(), validate_protocols=True)

    assert result.items[0].validation[0]["validator"] == "official-hysteria"
    assert result.items[0].validation[0]["state"] == "validator_missing"
    assert result.items[1].validation[0]["validator"] == "xray-core"
