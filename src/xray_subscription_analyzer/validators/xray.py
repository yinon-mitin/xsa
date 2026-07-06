"""Xray-core static configuration validation."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from xray_subscription_analyzer.errors import StorageError


@dataclass(frozen=True)
class XrayBinary:
    """Configured Xray binary."""

    path: Path
    label: str


@dataclass(frozen=True)
class XrayValidationResult:
    """Static Xray validation result."""

    config_path: str
    binary: str
    label: str
    version: str | None
    valid: bool
    duration_ms: float
    stdout: str
    stderr: str
    error: str | None = None
    timed_out: bool = False


UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)


def configured_binaries(paths: list[Path] | None = None) -> list[XrayBinary]:
    """Return configured binaries or the system `xray` binary when present."""

    if paths:
        return [XrayBinary(path=path, label=path.name) for path in paths]
    discovered = shutil.which("xray")
    return [XrayBinary(path=Path(discovered), label="system")] if discovered else []


def detect_version(binary: XrayBinary, *, timeout_seconds: float = 5.0) -> str | None:
    """Detect Xray version without invoking a shell."""

    try:
        completed = subprocess.run(  # noqa: S603 - configured Xray binary, no shell.
            [str(binary.path), "version"],
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            env=_sanitized_env(),
        )
    except (OSError, subprocess.SubprocessError):
        return None
    output = (completed.stdout or completed.stderr).splitlines()
    return output[0][:200] if output else None


def validate_config_file(
    config_path: Path,
    *,
    binaries: list[XrayBinary],
    timeout_seconds: float = 10.0,
) -> list[XrayValidationResult]:
    """Validate one generated config with every configured Xray binary."""

    results: list[XrayValidationResult] = []
    for binary in binaries:
        version = detect_version(binary, timeout_seconds=min(timeout_seconds, 5.0))
        started = time.perf_counter()
        try:
            completed = subprocess.run(  # noqa: S603 - configured Xray binary, no shell.
                [str(binary.path), "run", "-test", "-config", str(config_path)],
                check=False,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                env=_sanitized_env(),
                cwd=str(config_path.parent),
            )
            duration_ms = (time.perf_counter() - started) * 1000
            results.append(
                XrayValidationResult(
                    config_path=str(config_path),
                    binary=str(binary.path),
                    label=binary.label,
                    version=version,
                    valid=completed.returncode == 0,
                    duration_ms=duration_ms,
                    stdout=_sanitize_output(completed.stdout),
                    stderr=_sanitize_output(completed.stderr),
                    error=None if completed.returncode == 0 else "ValidationFailed",
                )
            )
        except subprocess.TimeoutExpired as exc:
            duration_ms = (time.perf_counter() - started) * 1000
            results.append(
                XrayValidationResult(
                    config_path=str(config_path),
                    binary=str(binary.path),
                    label=binary.label,
                    version=version,
                    valid=False,
                    duration_ms=duration_ms,
                    stdout=_sanitize_output(_timeout_output(exc, "stdout")),
                    stderr=_sanitize_output(_timeout_output(exc, "stderr")),
                    error="Timeout",
                    timed_out=True,
                )
            )
        except OSError as exc:
            duration_ms = (time.perf_counter() - started) * 1000
            results.append(
                XrayValidationResult(
                    config_path=str(config_path),
                    binary=str(binary.path),
                    label=binary.label,
                    version=version,
                    valid=False,
                    duration_ms=duration_ms,
                    stdout="",
                    stderr="",
                    error=exc.__class__.__name__,
                )
            )
    return results


def write_temp_config(payload: bytes) -> Path:
    """Write a restricted temporary config file for validation."""

    directory = Path(tempfile.mkdtemp(prefix="xsa-xray-"))
    os.chmod(directory, 0o700)
    path = directory / "config.json"
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
    except Exception as exc:
        raise StorageError(f"Temporary Xray config write failed: {exc}") from exc
    return path


def _sanitized_env() -> dict[str, str]:
    allowed = {"PATH", "SYSTEMROOT", "WINDIR"}
    return {key: value for key, value in os.environ.items() if key.upper() in allowed}


def _sanitize_output(value: str | None) -> str:
    if not value:
        return ""
    redacted = UUID_RE.sub("[REDACTED-UUID]", value)
    return redacted[:4000]


def _timeout_output(exc: subprocess.TimeoutExpired, name: str) -> str | None:
    fallback_name = "output" if name == "stdout" else name
    value = getattr(exc, name, None) or getattr(exc, fallback_name, None)
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value if isinstance(value, str) else None
