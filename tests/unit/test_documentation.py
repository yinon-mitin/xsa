from __future__ import annotations

import re
from pathlib import Path

from typer.testing import CliRunner

from xray_subscription_analyzer.cli import app

runner = CliRunner()


DOC_PATHS = [*Path("docs").rglob("*.md"), Path("README.md")]


def _docs_text() -> str:
    return "\n".join(path.read_text(encoding="utf-8") for path in DOC_PATHS)


def test_documentation_has_no_live_secret() -> None:
    text = _docs_text()

    assert "JMq" + "EZ9Sc5nuhL9zb" not in text
    assert "fl-sub.yifilter.uk/" not in text


def test_documented_core_commands_exist() -> None:
    commands = [
        ["quick", "--help"],
        ["guide", "--help"],
        ["examples", "--help"],
        ["inspect", "--help"],
        ["inspect-links", "--help"],
        ["validate", "--help"],
        ["raw", "export", "--help"],
        ["config", "build", "--help"],
        ["validator", "list", "--help"],
        ["validator", "doctor", "--help"],
        ["cache", "status", "--help"],
        ["cache", "clear", "--help"],
        ["cache", "doctor", "--help"],
        ["doctor", "--help"],
    ]

    for command in commands:
        result = runner.invoke(app, command)
        assert result.exit_code == 0, command


def test_documentation_mentions_critical_safety_flags() -> None:
    text = _docs_text()

    for flag in ["--authorized", "--include-sensitive", "--input-file-mode", "--validate"]:
        assert flag in text


def test_documented_shell_commands_use_placeholders() -> None:
    text = _docs_text()
    code_blocks = re.findall(r"```bash\n(.*?)```", text, flags=re.DOTALL)

    assert code_blocks
    for block in code_blocks:
        assert "JMq" + "EZ9Sc5nuhL9zb" not in block
        assert "fl-sub.yifilter.uk/" not in block
