"""Authorized endpoint reachability and latency checks."""

from __future__ import annotations

import asyncio
import socket
import ssl
import statistics
import time
from datetime import UTC, datetime
from typing import Literal

from xray_subscription_analyzer.models import InspectReport, LatencyStats, ReachabilityResult


async def check_report_reachability(
    report: InspectReport,
    *,
    samples: int,
    timeout: float,
    check_tls: bool = True,
) -> list[ReachabilityResult]:
    """Check only endpoints explicitly extracted from a report."""

    endpoints: list[tuple[str, int, str | None]] = []
    for configuration in report.configurations:
        connection = configuration.connection
        if connection.address and connection.port:
            security = (
                configuration.stream_settings.security.value
                if configuration.stream_settings and configuration.stream_settings.security
                else None
            )
            endpoints.append((connection.address, connection.port, security))
    results: list[ReachabilityResult] = []
    for host, port, security in endpoints:
        results.append(
            await check_endpoint(
                host,
                port,
                samples=samples,
                timeout=timeout,
                check_tls=check_tls and security in {"tls", "reality"},
            )
        )
    return results


async def check_endpoint(
    host: str,
    port: int,
    *,
    samples: int = 1,
    timeout: float = 5.0,
    check_tls: bool = False,
) -> ReachabilityResult:
    """Run bounded DNS/TCP/TLS checks against one explicit endpoint."""

    checked_at = datetime.now(UTC)
    try:
        started = time.perf_counter()
        infos = await asyncio.wait_for(
            asyncio.to_thread(socket.getaddrinfo, host, port, type=socket.SOCK_STREAM),
            timeout=timeout,
        )
        dns_duration_ms = (time.perf_counter() - started) * 1000
        addresses = sorted({str(info[4][0]) for info in infos})
    except (OSError, TimeoutError) as exc:
        timed_out = isinstance(exc, (TimeoutError, asyncio.TimeoutError))
        return ReachabilityResult(
            host=host,
            port=port,
            state="timeout" if timed_out else "dns_failed",
            error_class=exc.__class__.__name__,
            checked_at=checked_at,
            latency=[_stats("dns_lookup_duration", [], samples, checked_at, failures=samples)],
        )

    tcp_samples: list[float] = []
    tls_samples: list[float] = []
    failures = 0
    tls_failures = 0
    last_error: str | None = None
    for _ in range(max(1, samples)):
        try:
            _reader, writer, tcp_ms = await _tcp_connect(host, port, timeout=timeout)
            tcp_samples.append(tcp_ms)
            if check_tls:
                try:
                    tls_ms = await _tls_handshake(host, port, timeout=timeout)
                    tls_samples.append(tls_ms)
                except (OSError, TimeoutError, ssl.SSLError) as exc:
                    tls_failures += 1
                    last_error = exc.__class__.__name__
            writer.close()
            await writer.wait_closed()
        except (OSError, TimeoutError) as exc:
            failures += 1
            last_error = exc.__class__.__name__
    state = _state(tcp_samples, failures, tls_samples, tls_failures, check_tls)
    latency = [_stats("dns_lookup_duration", [dns_duration_ms], 1, checked_at, failures=0)]
    latency.append(
        _stats("tcp_connect_latency", tcp_samples, samples, checked_at, failures=failures)
    )
    if check_tls:
        latency.append(
            _stats(
                "tls_handshake_latency",
                tls_samples,
                samples,
                checked_at,
                failures=tls_failures,
            )
        )
    return ReachabilityResult(
        host=host,
        port=port,
        state=state,
        dns_addresses=addresses,
        tcp_connect_latency_ms=tcp_samples[0] if tcp_samples else None,
        tls_handshake_latency_ms=tls_samples[0] if tls_samples else None,
        latency=latency,
        error_class=last_error,
        checked_at=checked_at,
    )


async def _tcp_connect(
    host: str,
    port: int,
    *,
    timeout: float,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, float]:
    started = time.perf_counter()
    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
    return reader, writer, (time.perf_counter() - started) * 1000


async def _tls_handshake(host: str, port: int, *, timeout: float) -> float:
    context = ssl.create_default_context()
    started = time.perf_counter()
    _reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port, ssl=context, server_hostname=host),
        timeout=timeout,
    )
    writer.close()
    await writer.wait_closed()
    return (time.perf_counter() - started) * 1000


def _state(
    tcp_samples: list[float],
    failures: int,
    tls_samples: list[float],
    tls_failures: int,
    check_tls: bool,
) -> Literal[
    "tcp_unreachable",
    "tcp_reachable",
    "tls_failed",
    "tls_reachable",
    "indeterminate",
]:
    if not tcp_samples:
        return "tcp_unreachable" if failures else "indeterminate"
    if check_tls:
        if tls_samples:
            return "tls_reachable"
        if tls_failures:
            return "tls_failed"
    return "tcp_reachable"


def _stats(
    metric: str,
    values: list[float],
    expected_samples: int,
    timestamp: datetime,
    *,
    failures: int,
) -> LatencyStats:
    sorted_values = sorted(values)
    p95 = sorted_values[int((len(sorted_values) - 1) * 0.95)] if sorted_values else None
    jitter = (
        statistics.pstdev(sorted_values)
        if len(sorted_values) > 1
        else 0.0
        if sorted_values
        else None
    )
    return LatencyStats(
        metric=metric,
        sample_count=len(values),
        minimum_ms=min(values) if values else None,
        average_ms=statistics.fmean(values) if values else None,
        maximum_ms=max(values) if values else None,
        median_ms=statistics.median(values) if values else None,
        p95_ms=p95,
        jitter_ms=jitter,
        failure_ratio=failures / max(1, expected_samples),
        timestamp=timestamp,
    )
