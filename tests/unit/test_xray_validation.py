from __future__ import annotations

import os
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import pytest

from xray_subscription_analyzer.validators.xray import (
    XrayBinary,
    detect_version,
    validate_config_file,
    write_temp_config,
)


def test_detect_version_uses_argument_array(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, stdout="Xray 1.8.0\n", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    version = detect_version(XrayBinary(path=Path("/usr/bin/xray"), label="system"))

    assert version == "Xray 1.8.0"
    assert calls == [["/usr/bin/xray", "version"]]


def test_validate_config_success_and_redaction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = tmp_path / "config.json"
    config.write_text("{}")
    calls: list[list[str]] = []

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        if args[1] == "version":
            return subprocess.CompletedProcess(args, 0, stdout="Xray 1.8.0\n", stderr="")
        return subprocess.CompletedProcess(
            args,
            0,
            stdout="ok 11111111-1111-4111-8111-111111111111",
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = validate_config_file(
        config,
        binaries=[XrayBinary(path=Path("/usr/bin/xray"), label="system")],
    )[0]

    assert calls[1] == ["/usr/bin/xray", "run", "-test", "-config", str(config)]
    assert result.valid is True
    assert "[REDACTED-UUID]" in result.stdout


def test_validate_config_failure_and_timeout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = tmp_path / "config.json"
    config.write_text("{}")

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if args[1] == "version":
            return subprocess.CompletedProcess(args, 0, stdout="Xray 1.8.0\n", stderr="")
        raise subprocess.TimeoutExpired(args, timeout=1, output=b"", stderr=b"late")

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = validate_config_file(
        config,
        binaries=[XrayBinary(path=Path("/usr/bin/xray"), label="system")],
        timeout_seconds=1,
    )[0]

    assert result.valid is False
    assert result.timed_out is True
    assert result.error == "Timeout"
    assert result.stderr == "late"


def test_write_temp_config_restricted_permissions() -> None:
    path = write_temp_config(b"{}")

    assert path.exists()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert path.name == "config.json"
    assert Path(tempfile.gettempdir()).resolve() in path.resolve().parents

    path.unlink()
    os.rmdir(path.parent)
