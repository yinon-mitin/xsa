from __future__ import annotations

import asyncio

import pytest
from typer.testing import CliRunner

from xray_subscription_analyzer.checkers.reachability import check_endpoint
from xray_subscription_analyzer.cli import app

runner = CliRunner()


@pytest.mark.asyncio
async def test_tcp_reachability_and_latency_stats(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeWriter:
        def close(self) -> None:
            pass

        async def wait_closed(self) -> None:
            pass

    async def fake_tcp_connect(
        host: str,
        port: int,
        *,
        timeout: float,
    ) -> tuple[asyncio.StreamReader, FakeWriter, float]:
        return asyncio.StreamReader(), FakeWriter(), 1.5

    monkeypatch.setattr(
        "xray_subscription_analyzer.checkers.reachability.socket.getaddrinfo",
        lambda *args, **kwargs: [(None, None, None, None, ("127.0.0.1", 443))],
    )
    monkeypatch.setattr(
        "xray_subscription_analyzer.checkers.reachability._tcp_connect",
        fake_tcp_connect,
    )

    result = await check_endpoint(
        "127.0.0.1",
        443,
        samples=2,
        timeout=2,
        check_tls=False,
    )

    assert result.state == "tcp_reachable"
    assert result.tcp_connect_latency_ms is not None
    tcp_stats = next(item for item in result.latency if item.metric == "tcp_connect_latency")
    assert tcp_stats.sample_count == 2
    assert tcp_stats.failure_ratio == 0


@pytest.mark.asyncio
async def test_tcp_unreachable_state() -> None:
    result = await check_endpoint("127.0.0.1", 9, samples=1, timeout=0.2, check_tls=False)

    assert result.state in {"tcp_unreachable", "timeout"}
    assert result.latency[1].metric == "tcp_connect_latency"


def test_endpoint_inspect_requires_authorization() -> None:
    result = runner.invoke(app, ["endpoint", "inspect", "127.0.0.1", "443"])

    assert result.exit_code == 2
    assert "require --authorized" in result.stdout


def test_inspect_reachability_requires_authorization() -> None:
    result = runner.invoke(
        app,
        [
            "inspect",
            "vless://11111111-1111-4111-8111-111111111111@example.com:443",
            "--check-reachability",
        ],
    )

    assert result.exit_code == 2
    assert "Active checks require --authorized" in result.stdout
