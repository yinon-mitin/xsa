"""Official Hysteria 2 client static validation provider."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import yaml

from xray_subscription_analyzer.config import AppConfig
from xray_subscription_analyzer.logging import redact_value
from xray_subscription_analyzer.models import (
    Hysteria2Settings,
    NormalizedConfiguration,
    ProtocolValidationResult,
    ValidationContext,
    ValidatorAvailability,
)

MAX_VALIDATOR_OUTPUT = 4000


class Hysteria2Validator:
    """Validate Hysteria 2 configs with the official Hysteria client when available."""

    protocol = "hysteria2"
    name = "official-hysteria"

    def __init__(
        self,
        *,
        config: AppConfig,
        binary_paths: list[Path] | None = None,
    ) -> None:
        self.config = config
        self.binary_paths = binary_paths or [
            item.path for item in config.validators.hysteria2.binaries
        ]

    async def detect(self) -> ValidatorAvailability:
        """Detect the first usable Hysteria binary."""

        binary = _first_binary(self.binary_paths)
        if binary is None:
            return ValidatorAvailability(
                protocol=self.protocol,
                name=self.name,
                available=False,
                status="validator_missing",
                error="No executable Hysteria binary was found.",
            )
        version = _detect_version(binary)
        return ValidatorAvailability(
            protocol=self.protocol,
            name=self.name,
            available=True,
            binary=str(binary),
            label=binary.name,
            version=version,
            status="available",
        )

    async def validate(
        self,
        configuration: NormalizedConfiguration,
        context: ValidationContext,
    ) -> ProtocolValidationResult:
        """Validate one Hysteria 2 configuration with a safe local command."""

        if configuration.hysteria2 is None or configuration.connection.protocol != "hysteria2":
            return ProtocolValidationResult(
                protocol=configuration.connection.protocol,
                validator=self.name,
                state="validator_unsupported",
                valid=None,
                generated_config_label="generated_validation_unavailable",
                error="Configuration is not Hysteria 2.",
                checked_at=datetime.now(UTC),
            )
        availability = await self.detect()
        if not availability.available or availability.binary is None:
            return ProtocolValidationResult(
                protocol="hysteria2",
                validator=self.name,
                state="validator_missing",
                valid=None,
                generated_config_label="generated_validation_unavailable",
                error=availability.error,
                checked_at=datetime.now(UTC),
            )
        binary = Path(availability.binary)
        started = time.perf_counter()
        secrets = _configuration_secrets(configuration.hysteria2)
        with tempfile.TemporaryDirectory(prefix="xsa-hysteria-validate-") as directory_name:
            directory = Path(directory_name)
            os.chmod(directory, 0o700)
            config_path = directory / "client.yaml"
            payload = build_hysteria2_client_config(configuration, include_local_mode=True)
            _write_yaml(config_path, payload)
            command = _validation_command(binary, config_path)
            try:
                completed = subprocess.run(  # noqa: S603 - configured binary, shell disabled.
                    command,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=context.timeout_seconds,
                    env=_sanitized_env(),
                    cwd=str(directory),
                )
            except subprocess.TimeoutExpired as exc:
                return ProtocolValidationResult(
                    protocol="hysteria2",
                    validator=self.name,
                    state="timeout",
                    valid=False,
                    binary=str(binary),
                    binary_label=binary.name,
                    version=availability.version,
                    duration_ms=(time.perf_counter() - started) * 1000,
                    diagnostic_category="timeout",
                    stdout=_sanitize_output(_timeout_output(exc, "stdout"), secrets=secrets),
                    stderr=_sanitize_output(_timeout_output(exc, "stderr"), secrets=secrets),
                    checked_at=datetime.now(UTC),
                    generated_config_label="generated_validation_unavailable",
                    error="Timeout",
                )
            except OSError as exc:
                return ProtocolValidationResult(
                    protocol="hysteria2",
                    validator=self.name,
                    state="execution_failed",
                    valid=False,
                    binary=str(binary),
                    binary_label=binary.name,
                    version=availability.version,
                    duration_ms=(time.perf_counter() - started) * 1000,
                    diagnostic_category=exc.__class__.__name__,
                    checked_at=datetime.now(UTC),
                    generated_config_label="generated_validation_unavailable",
                    error=exc.__class__.__name__,
                )
        stdout = _sanitize_output(completed.stdout, secrets=secrets)
        stderr = _sanitize_output(completed.stderr, secrets=secrets)
        unsupported = _looks_like_unsupported_command(stdout, stderr)
        valid = completed.returncode == 0 and not unsupported
        state: Literal["valid", "invalid", "validator_unsupported"] = (
            "valid" if valid else "invalid"
        )
        if unsupported:
            state = "validator_unsupported"
        return ProtocolValidationResult(
            protocol="hysteria2",
            validator=self.name,
            state=state,
            valid=valid if not unsupported else None,
            binary=str(binary),
            binary_label=binary.name,
            version=availability.version,
            duration_ms=(time.perf_counter() - started) * 1000,
            diagnostic_category="ok"
            if valid
            else ("unsupported_command" if unsupported else "validation_failed"),
            stdout=stdout,
            stderr=stderr,
            checked_at=datetime.now(UTC),
            generated_config_label="generated_validated"
            if valid
            else "generated_validation_unavailable",
            error=None if valid else ("UnsupportedValidationCommand" if unsupported else "Invalid"),
        )


def build_hysteria2_client_config(
    configuration: NormalizedConfiguration,
    *,
    include_local_mode: bool,
) -> dict[str, Any]:
    """Build a Hysteria client config from normalized Hysteria settings."""

    hy2 = configuration.hysteria2
    if hy2 is None:
        raise ValueError("Configuration is not Hysteria 2.")
    payload: dict[str, Any] = {"server": _server_value(hy2)}
    if hy2.auth is not None:
        payload["auth"] = hy2.auth.get_secret_value()
    if hy2.tls is not None:
        tls: dict[str, Any] = {}
        if hy2.tls.sni is not None:
            tls["sni"] = hy2.tls.sni
        if hy2.tls.insecure is not None:
            tls["insecure"] = hy2.tls.insecure
        if hy2.tls.pin_sha256 is not None:
            tls["pinSHA256"] = hy2.tls.pin_sha256.get_secret_value()
        if hy2.tls.client_key is not None:
            tls["clientKey"] = hy2.tls.client_key.get_secret_value()
        if tls:
            payload["tls"] = tls
    if hy2.obfuscation is not None and hy2.obfuscation.type:
        obfs: dict[str, Any] = {"type": hy2.obfuscation.type}
        selector: dict[str, Any] = {}
        if hy2.obfuscation.password is not None:
            selector["password"] = hy2.obfuscation.password.get_secret_value()
        if hy2.obfuscation.min_packet_size is not None:
            selector["minPacketSize"] = hy2.obfuscation.min_packet_size
        if hy2.obfuscation.max_packet_size is not None:
            selector["maxPacketSize"] = hy2.obfuscation.max_packet_size
        if selector:
            obfs[hy2.obfuscation.type] = selector
        payload["obfs"] = obfs
    if hy2.transport is not None:
        udp = {
            key: value
            for key, value in {
                "hopInterval": hy2.transport.hop_interval,
                "minHopInterval": hy2.transport.min_hop_interval,
                "maxHopInterval": hy2.transport.max_hop_interval,
            }.items()
            if value is not None
        }
        transport: dict[str, Any] = {"type": hy2.transport.type or "udp"}
        if udp:
            transport["udp"] = udp
        payload["transport"] = transport
    if hy2.quic is not None:
        payload["quic"] = _drop_none(
            {
                "initStreamReceiveWindow": hy2.quic.init_stream_receive_window,
                "maxStreamReceiveWindow": hy2.quic.max_stream_receive_window,
                "initConnReceiveWindow": hy2.quic.init_conn_receive_window,
                "maxConnReceiveWindow": hy2.quic.max_conn_receive_window,
                "maxIdleTimeout": hy2.quic.max_idle_timeout,
                "keepAlivePeriod": hy2.quic.keep_alive_period,
                "disablePathMTUDiscovery": hy2.quic.disable_path_mtu_discovery,
                "sockopts": hy2.quic.sockopts,
            }
        )
    if hy2.bandwidth is not None:
        bandwidth = {
            key: value.original
            for key, value in {"up": hy2.bandwidth.up, "down": hy2.bandwidth.down}.items()
            if value is not None
        }
        if bandwidth:
            payload["bandwidth"] = bandwidth
    if hy2.fast_open is not None:
        payload["fastOpen"] = hy2.fast_open
    if hy2.lazy is not None:
        payload["lazy"] = hy2.lazy
    if hy2.resolver is not None:
        payload["resolver"] = hy2.resolver
    if include_local_mode and not any(key in payload for key in ["socks5", "http"]):
        payload["socks5"] = {"listen": "127.0.0.1:0", "disableUDP": False}
    return payload


def configured_binaries(paths: list[Path] | None = None) -> list[Path]:
    """Return explicit or discovered Hysteria binaries."""

    if paths:
        return [_validate_binary_path(path) for path in paths]
    return [
        Path(path)
        for path in (shutil.which("hysteria"), shutil.which("hysteria2"))
        if path is not None
    ]


def _first_binary(paths: list[Path] | None) -> Path | None:
    binaries = configured_binaries(paths)
    return binaries[0] if binaries else None


def _validate_binary_path(path: Path) -> Path:
    candidate = path.expanduser()
    if candidate.is_symlink():
        raise ValueError("Symlinked Hysteria binary paths are not accepted.")
    if candidate.is_dir():
        raise ValueError("Hysteria binary path is a directory.")
    if not candidate.is_file():
        raise ValueError("Hysteria binary path does not exist.")
    if not os.access(candidate, os.X_OK):
        raise ValueError("Hysteria binary path is not executable.")
    return candidate.resolve()


def _server_value(hy2: Hysteria2Settings) -> str:
    host = hy2.host or hy2.server
    port = hy2.multi_port or (
        str(hy2.port) if hy2.port is not None and not hy2.port_omitted else ""
    )
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"{host}:{port}" if port else host


def _validation_command(binary: Path, config_path: Path) -> list[str]:
    return [str(binary), "client", "--config", str(config_path), "--dry-run"]


def _detect_version(binary: Path, *, timeout_seconds: float = 5.0) -> str | None:
    for args in ([str(binary), "version"], [str(binary), "--version"]):
        try:
            completed = subprocess.run(  # noqa: S603 - configured binary, no shell.
                args,
                check=False,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                env=_sanitized_env(),
            )
        except (OSError, subprocess.SubprocessError):
            continue
        output = (completed.stdout or completed.stderr).splitlines()
        if output:
            return _sanitize_output(output[0])
    return None


def _write_yaml(path: Path, payload: dict[str, Any]) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(yaml.safe_dump(payload, sort_keys=False).encode("utf-8"))
        handle.flush()
        os.fsync(handle.fileno())


def _sanitized_env() -> dict[str, str]:
    allowed = {"PATH", "SYSTEMROOT", "WINDIR"}
    return {key: value for key, value in os.environ.items() if key.upper() in allowed}


def _configuration_secrets(hy2: Hysteria2Settings) -> list[str]:
    secrets: list[str] = []
    if hy2.auth is not None:
        secrets.append(hy2.auth.get_secret_value())
    if hy2.obfuscation and hy2.obfuscation.password is not None:
        secrets.append(hy2.obfuscation.password.get_secret_value())
    if hy2.tls and hy2.tls.pin_sha256 is not None:
        secrets.append(hy2.tls.pin_sha256.get_secret_value())
    if hy2.tls and hy2.tls.client_key is not None:
        secrets.append(hy2.tls.client_key.get_secret_value())
    return [secret for secret in secrets if secret]


def _sanitize_output(value: str | None, *, secrets: list[str] | None = None) -> str:
    if not value:
        return ""
    redacted = str(redact_value(value))
    for secret in secrets or []:
        redacted = redacted.replace(secret, "[REDACTED]")
    return redacted[:MAX_VALIDATOR_OUTPUT]


def _timeout_output(exc: subprocess.TimeoutExpired, name: str) -> str | None:
    fallback_name = "output" if name == "stdout" else name
    value = getattr(exc, name, None) or getattr(exc, fallback_name, None)
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value if isinstance(value, str) else None


def _looks_like_unsupported_command(stdout: str, stderr: str) -> bool:
    combined = f"{stdout}\n{stderr}".lower()
    return any(marker in combined for marker in ["unknown flag", "unknown command", "dry-run"])


def _drop_none(value: dict[str, Any]) -> dict[str, Any]:
    return {key: item for key, item in value.items() if item is not None}
