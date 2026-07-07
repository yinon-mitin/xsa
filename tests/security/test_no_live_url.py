from __future__ import annotations

from pathlib import Path


def test_live_subscription_url_not_committed() -> None:
    forbidden = "JMq" + "EZ9Sc5nuhL9zb"
    paths = [
        path
        for path in Path(".").rglob("*")
        if path.is_file()
        and ".git" not in path.parts
        and "test-files" not in path.parts
        and "__pycache__" not in path.parts
        and ".pytest_cache" not in path.parts
        and ".mypy_cache" not in path.parts
        and ".ruff_cache" not in path.parts
    ]

    offenders = [
        str(path)
        for path in paths
        if forbidden in path.read_text(encoding="utf-8", errors="ignore")
    ]

    assert offenders == []
