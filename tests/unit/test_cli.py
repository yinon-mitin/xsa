from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from xray_subscription_analyzer.cli import _collect_inspect_inputs, app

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


def test_collect_subscription_url_input_file_skips_comments(tmp_path: Path) -> None:
    path = tmp_path / "sources.txt"
    path.write_text(
        "# comment\n\nhttps://example.com/subscription\nhttps://example.net/second\n",
        encoding="utf-8",
    )

    values = _collect_inspect_inputs(
        [],
        input_file=path,
        stdin=False,
        input_file_mode="subscription-urls",
    )

    assert values == ["https://example.com/subscription", "https://example.net/second"]


def test_collect_subscription_url_input_file_rejects_unsupported_scheme(
    tmp_path: Path,
) -> None:
    path = tmp_path / "sources.txt"
    path.write_text("ftp://example.com/subscription\n", encoding="utf-8")

    with pytest.raises(ValueError, match="Unsupported subscription URL scheme on line 1"):
        _collect_inspect_inputs(
            [],
            input_file=path,
            stdin=False,
            input_file_mode="subscription-urls",
        )


def test_collect_proxy_link_input_file_returns_file_path(tmp_path: Path) -> None:
    path = tmp_path / "links.txt"
    path.write_text("vless://example\n", encoding="utf-8")

    values = _collect_inspect_inputs(
        [],
        input_file=path,
        stdin=False,
        input_file_mode="proxy-links",
    )

    assert values == [str(path)]


def test_inspect_requires_authorization_for_checks() -> None:
    result = runner.invoke(app, ["inspect", "https://example.com/sub", "--check"])

    assert result.exit_code == 2
    assert "Active checks require --authorized" in result.stdout


def test_quick_proxy_link_file_writes_safe_report(tmp_path: Path) -> None:
    path = tmp_path / "proxies.txt"
    output = tmp_path / "quick.md"
    path.write_text(
        (
            "vless://11111111-1111-4111-8111-111111111111@"
            "server.example.com:443?type=tcp&security=tls#Demo"
        ),
        encoding="utf-8",
    )

    result = runner.invoke(app, ["quick", str(path), "--output", str(output)])

    assert result.exit_code == 0
    assert "Analysis complete." in result.stdout
    assert "Input type: proxy-link file" in result.stdout
    assert output.is_file()
    assert "11111111-1111-4111-8111-111111111111" not in output.read_text(encoding="utf-8")


def test_examples_and_guide_use_placeholder_values() -> None:
    examples = runner.invoke(app, ["examples"])
    guide = runner.invoke(app, ["guide"])

    assert examples.exit_code == 0
    assert guide.exit_code == 0
    assert "example.com/subscription-token" in examples.stdout
    assert "Safe first command: xsa quick INPUT" in guide.stdout


def test_init_creates_workspace(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"

    result = runner.invoke(app, ["init", "--workspace", str(workspace)])

    assert result.exit_code == 0
    assert (workspace / "data" / "reports").is_dir()
    assert (workspace / "state").is_dir()
