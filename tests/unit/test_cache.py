from __future__ import annotations

import gc
import sqlite3
import threading
import time
import warnings
from pathlib import Path

import pytest

from xray_subscription_analyzer.errors import StorageError
from xray_subscription_analyzer.storage.cache import EnrichmentCache, cache_key


def test_cache_hit_miss_and_hashed_sensitive_key(tmp_path: Path) -> None:
    cache = EnrichmentCache(tmp_path / "cache.sqlite3")

    assert cache.get(provider="dns", query_type="A", query_value="example.com") is None
    cache.set(
        provider="dns",
        query_type="A",
        query_value="https://example.com/token",
        result={"answers": ["192.0.2.1"]},
        ttl_seconds=60,
        source_ttl=60,
        status="success",
    )

    entry = cache.get(provider="dns", query_type="A", query_value="https://example.com/token")

    assert entry is not None
    assert entry.result == {"answers": ["192.0.2.1"]}
    assert "token" not in entry.cache_key
    assert (
        cache_key(
            provider="dns",
            query_type="A",
            query_value="https://example.com/token",
        )
        == entry.cache_key
    )


def test_cache_ttl_expiry_and_stale_fallback(tmp_path: Path) -> None:
    cache = EnrichmentCache(tmp_path / "cache.sqlite3")
    cache.set(
        provider="dns",
        query_type="A",
        query_value="example.com",
        result={"answers": []},
        ttl_seconds=0,
        source_ttl=None,
        status="error",
        error_class="NXDOMAIN",
    )
    time.sleep(0.01)

    assert cache.get(provider="dns", query_type="A", query_value="example.com") is None
    stale = cache.get(
        provider="dns",
        query_type="A",
        query_value="example.com",
        allow_stale=True,
    )
    assert stale is not None
    assert stale.error_class == "NXDOMAIN"


def test_cache_negative_cache_and_clear_filters(tmp_path: Path) -> None:
    cache = EnrichmentCache(tmp_path / "cache.sqlite3")
    cache.set(
        provider="dns",
        query_type="A",
        query_value="missing.example",
        result={"error": "NXDOMAIN"},
        ttl_seconds=300,
        source_ttl=None,
        status="error",
        error_class="NXDOMAIN",
    )
    cache.set(
        provider="rdap",
        query_type="ip",
        query_value="192.0.2.1",
        result={"status": "ok"},
        ttl_seconds=300,
        source_ttl=None,
        status="success",
    )

    status = cache.status()
    assert {group["provider"] for group in status["groups"]} == {"dns", "rdap"}
    assert cache.clear(provider="dns") == 1
    assert cache.get(provider="dns", query_type="A", query_value="missing.example") is None
    assert cache.get(provider="rdap", query_type="ip", query_value="192.0.2.1") is not None


def test_cache_verbose_status_vacuum_and_doctor(tmp_path: Path) -> None:
    cache = EnrichmentCache(tmp_path / "cache.sqlite3")
    cache.set(
        provider="dns",
        query_type="A",
        query_value="example.com",
        result={"answers": ["192.0.2.1"]},
        ttl_seconds=60,
        source_ttl=60,
        status="success",
    )

    status = cache.status(verbose=True)
    assert status["groups"][0]["provider"] == "dns"
    assert status["status_groups"] == [{"provider": "dns", "status": "success", "count": 1}]

    cache.vacuum()
    doctor = cache.doctor()

    assert doctor["ok"] is True
    assert doctor["integrity"] == "ok"
    assert doctor["schema_exists"] is True
    assert doctor["unsupported_schema_entries"] == 0


def test_cache_concurrent_access(tmp_path: Path) -> None:
    cache_path = tmp_path / "cache.sqlite3"

    def write(index: int) -> None:
        cache = EnrichmentCache(cache_path)
        cache.set(
            provider="dns",
            query_type="A",
            query_value=f"example-{index}.com",
            result={"index": index},
            ttl_seconds=60,
            source_ttl=60,
            status="success",
        )

    threads = [threading.Thread(target=write, args=(index,)) for index in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert sum(group["count"] for group in EnrichmentCache(cache_path).status()["groups"]) == 8


def test_cache_schema_migration_ignores_old_schema_entry(tmp_path: Path) -> None:
    cache = EnrichmentCache(tmp_path / "cache.sqlite3")
    cache.set(
        provider="dns",
        query_type="A",
        query_value="example.com",
        result={"answers": ["192.0.2.1"]},
        ttl_seconds=60,
        source_ttl=60,
        status="success",
    )
    connection = sqlite3.connect(tmp_path / "cache.sqlite3")
    try:
        connection.execute("UPDATE enrichment_cache SET schema_version = 0")
        connection.commit()
    finally:
        connection.close()

    assert cache.get(provider="dns", query_type="A", query_value="example.com") is None


def test_cache_corruption_handling(tmp_path: Path) -> None:
    path = tmp_path / "cache.sqlite3"
    path.write_text("not sqlite", encoding="utf-8")

    with pytest.raises(StorageError):
        EnrichmentCache(path)


def test_cache_corruption_closes_failed_connection(tmp_path: Path) -> None:
    path = tmp_path / "cache.sqlite3"
    path.write_text("not sqlite", encoding="utf-8")

    with warnings.catch_warnings():
        warnings.simplefilter("error", ResourceWarning)
        with pytest.raises(StorageError):
            EnrichmentCache(path)
        gc.collect()
