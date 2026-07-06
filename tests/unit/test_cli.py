from __future__ import annotations

from pathlib import Path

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
