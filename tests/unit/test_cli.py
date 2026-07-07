from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from xray_subscription_analyzer.cli import app

runner = CliRunner()


def test_doctor() -> None:
    result = runner.invoke(app, ["doctor"])

    assert result.exit_code == 0
    assert "Python package import: ok" in result.stdout


def test_profile_list() -> None:
    result = runner.invoke(app, ["profile", "list"])

    assert result.exit_code == 0
    assert "generic" in result.stdout


def test_validator_list() -> None:
    result = runner.invoke(app, ["validator", "list"])

    assert result.exit_code == 0
    assert "Protocol Validators" in result.stdout
    assert "hysteria2" in result.stdout


def test_validate_hysteria_reports_missing_binary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("shutil.which", lambda _name: None)
    path = tmp_path / "hy2.txt"
    path.write_text("hysteria2://password@example.com/?sni=front.example.com#HY2", encoding="utf-8")

    result = runner.invoke(app, ["validate", str(path), "--protocol", "hysteria2"])

    assert result.exit_code == 60
    assert "validator_missing" in result.stdout
    assert "password" not in result.stdout


def test_inspect_requires_authorization_for_checks() -> None:
    result = runner.invoke(app, ["inspect", "https://example.com/sub", "--check"])

    assert result.exit_code == 2
    assert "Active checks require --authorized" in result.stdout


def test_init_creates_workspace(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"

    result = runner.invoke(app, ["init", "--workspace", str(workspace)])

    assert result.exit_code == 0
    assert (workspace / "data" / "reports").is_dir()
    assert (workspace / "state").is_dir()
