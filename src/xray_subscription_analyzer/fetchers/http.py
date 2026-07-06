"""Bounded asynchronous HTTP fetching."""

from __future__ import annotations

import asyncio
import hashlib
import random
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Final
from urllib.parse import urljoin

import httpx

from xray_subscription_analyzer.config import Limits
from xray_subscription_analyzer.errors import FetchError
from xray_subscription_analyzer.logging import redact_value
from xray_subscription_analyzer.models import FetchResult, SourceInput
from xray_subscription_analyzer.security.ssrf import validate_subscription_url

RETRY_STATUSES: Final[set[int]] = {429, 500, 502, 503, 504}


async def fetch_url(
    url: str,
    *,
    source: SourceInput,
    headers: Mapping[str, str],
    limits: Limits,
    allow_private_sources: bool = False,
    retries: int = 2,
) -> tuple[bytes, FetchResult]:
    """Fetch a URL with redirect, retry, timeout, and size limits."""

    validate_subscription_url(url, allow_private=allow_private_sources)
    start = time.perf_counter()
    redirect_chain: list[str] = []
    current_url = url
    timeout = httpx.Timeout(limits.request_timeout_seconds)
    async with httpx.AsyncClient(timeout=timeout, http2=True, follow_redirects=False) as client:
        for attempt in range(retries + 1):
            try:
                payload, response = await _fetch_once(
                    client,
                    current_url,
                    headers=headers,
                    limits=limits,
                    redirect_chain=redirect_chain,
                    allow_private_sources=allow_private_sources,
                )
            except (httpx.TimeoutException, httpx.NetworkError) as exc:
                if attempt >= retries:
                    raise FetchError(f"HTTP fetch failed: {exc}") from exc
                await asyncio.sleep(_backoff(attempt))
                continue
            if response.status_code in RETRY_STATUSES and attempt < retries:
                await asyncio.sleep(_retry_delay(response, attempt))
                continue
            duration_ms = (time.perf_counter() - start) * 1000
            return payload, FetchResult(
                source=source,
                status_code=response.status_code,
                duration_ms=duration_ms,
                response_size=len(payload),
                content_type=response.headers.get("content-type"),
                content_encoding=response.headers.get("content-encoding"),
                etag=response.headers.get("etag"),
                last_modified=response.headers.get("last-modified"),
                payload_sha256=hashlib.sha256(payload).hexdigest(),
                sanitized_redirect_chain=redirect_chain,
            )
    raise FetchError("HTTP fetch failed after retries.")


async def _fetch_once(
    client: httpx.AsyncClient,
    url: str,
    *,
    headers: Mapping[str, str],
    limits: Limits,
    redirect_chain: list[str],
    allow_private_sources: bool,
) -> tuple[bytes, httpx.Response]:
    current_url = url
    for _ in range(limits.redirect_limit + 1):
        validate_subscription_url(current_url, allow_private=allow_private_sources)
        async with client.stream("GET", current_url, headers=dict(headers)) as response:
            if response.is_redirect:
                location = response.headers.get("location")
                if not location:
                    raise FetchError("Redirect response did not include Location.")
                redirect_chain.append(str(redact_value(location)))
                current_url = urljoin(current_url, location)
                continue
            data = bytearray()
            async for chunk in response.aiter_bytes():
                data.extend(chunk)
                if len(data) > limits.max_response_bytes:
                    raise FetchError("Response exceeded configured size limit.")
            return bytes(data), response
    raise FetchError("Redirect limit exceeded.")


def _retry_delay(response: httpx.Response, attempt: int) -> float:
    retry_after = response.headers.get("retry-after")
    if retry_after:
        try:
            return min(float(retry_after), 30.0)
        except ValueError:
            try:
                parsed = parsedate_to_datetime(retry_after)
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=UTC)
                delay = min(max((parsed - datetime.now(UTC)).total_seconds(), 0.0), 30.0)
                return float(delay)
            except (TypeError, ValueError):
                pass
    return _backoff(attempt)


def _backoff(attempt: int) -> float:
    jitter = float(random.uniform(0.0, 0.1))  # noqa: S311
    return float(min(0.25 * (2**attempt) + jitter, 2.0))
