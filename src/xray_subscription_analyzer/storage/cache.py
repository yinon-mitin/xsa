"""SQLite-backed enrichment cache with ordinary report outputs elsewhere."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from xray_subscription_analyzer.errors import StorageError

SCHEMA_VERSION = 1


@dataclass(frozen=True)
class CacheEntry:
    """A cache entry returned from persistent storage."""

    cache_key: str
    provider: str
    query_type: str
    query_value: str
    result: dict[str, Any]
    created_at: datetime
    expires_at: datetime
    source_ttl: int | None
    status: str
    error_class: str | None
    schema_version: int

    @property
    def expired(self) -> bool:
        return datetime.now(UTC) >= self.expires_at


class EnrichmentCache:
    """Small SQLite cache for passive enrichment providers."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._initialize()

    def _initialize(self) -> None:
        last_error: sqlite3.DatabaseError | None = None
        for attempt in range(5):
            try:
                with self._connect() as connection:
                    cursor = connection.execute("PRAGMA journal_mode=WAL")
                    try:
                        cursor.fetchone()
                    finally:
                        cursor.close()
                    self._ensure_schema(connection)
                return
            except sqlite3.OperationalError as exc:
                last_error = exc
                if "locked" not in str(exc).lower() or attempt == 4:
                    break
                time.sleep(0.05 * (attempt + 1))
            except sqlite3.DatabaseError as exc:
                raise StorageError(f"Cache database could not be initialized: {exc}") from exc
        raise StorageError(f"Cache database could not be initialized: {last_error}") from last_error

    def get(
        self,
        *,
        provider: str,
        query_type: str,
        query_value: str,
        allow_stale: bool = False,
    ) -> CacheEntry | None:
        """Return a nonexpired entry, or a stale entry when explicitly allowed."""

        key = cache_key(provider=provider, query_type=query_type, query_value=query_value)
        try:
            with self._connect() as connection:
                row = connection.execute(
                    """
                    SELECT cache_key, provider, query_type, query_value, result, created_at,
                           expires_at, source_ttl, status, error_class, schema_version
                    FROM enrichment_cache
                    WHERE cache_key = ?
                    """,
                    (key,),
                ).fetchone()
        except sqlite3.DatabaseError as exc:
            raise StorageError(f"Cache read failed: {exc}") from exc
        if row is None:
            return None
        entry = _entry_from_row(row)
        if entry.schema_version != SCHEMA_VERSION:
            return None
        if entry.expired and not allow_stale:
            return None
        return entry

    def set(
        self,
        *,
        provider: str,
        query_type: str,
        query_value: str,
        result: dict[str, Any],
        ttl_seconds: int,
        source_ttl: int | None,
        status: str,
        error_class: str | None = None,
    ) -> CacheEntry:
        """Atomically upsert one cache entry."""

        now = datetime.now(UTC)
        expires_at = now + timedelta(seconds=max(0, ttl_seconds))
        key = cache_key(provider=provider, query_type=query_type, query_value=query_value)
        payload = json.dumps(result, sort_keys=True, separators=(",", ":"))
        try:
            with self._connect() as connection:
                connection.execute(
                    """
                    INSERT INTO enrichment_cache (
                        cache_key, provider, query_type, query_value, result, created_at,
                        expires_at, source_ttl, status, error_class, schema_version
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(cache_key) DO UPDATE SET
                        result=excluded.result,
                        created_at=excluded.created_at,
                        expires_at=excluded.expires_at,
                        source_ttl=excluded.source_ttl,
                        status=excluded.status,
                        error_class=excluded.error_class,
                        schema_version=excluded.schema_version
                    """,
                    (
                        key,
                        provider,
                        query_type,
                        _safe_query_value(query_value),
                        payload,
                        now.isoformat(),
                        expires_at.isoformat(),
                        source_ttl,
                        status,
                        error_class,
                        SCHEMA_VERSION,
                    ),
                )
        except sqlite3.DatabaseError as exc:
            raise StorageError(f"Cache write failed: {exc}") from exc
        return CacheEntry(
            cache_key=key,
            provider=provider,
            query_type=query_type,
            query_value=_safe_query_value(query_value),
            result=result,
            created_at=now,
            expires_at=expires_at,
            source_ttl=source_ttl,
            status=status,
            error_class=error_class,
            schema_version=SCHEMA_VERSION,
        )

    def status(self, *, verbose: bool = False) -> dict[str, Any]:
        """Return cache counts grouped by provider and query type."""

        try:
            with self._connect() as connection:
                cursor = connection.execute(
                    """
                    SELECT provider, query_type, COUNT(*),
                           SUM(CASE WHEN expires_at <= ? THEN 1 ELSE 0 END)
                    FROM enrichment_cache
                    GROUP BY provider, query_type
                    ORDER BY provider, query_type
                    """,
                    (datetime.now(UTC).isoformat(),),
                )
                try:
                    rows = cursor.fetchall()
                finally:
                    cursor.close()
                status_rows = []
                if verbose:
                    cursor = connection.execute(
                        """
                        SELECT provider, status, COUNT(*)
                        FROM enrichment_cache
                        GROUP BY provider, status
                        ORDER BY provider, status
                        """
                    )
                    try:
                        status_rows = cursor.fetchall()
                    finally:
                        cursor.close()
        except sqlite3.DatabaseError as exc:
            raise StorageError(f"Cache status failed: {exc}") from exc
        payload: dict[str, Any] = {
            "path": str(self.path),
            "schema_version": SCHEMA_VERSION,
            "groups": [
                {
                    "provider": row[0],
                    "query_type": row[1],
                    "count": row[2],
                    "expired": row[3] or 0,
                }
                for row in rows
            ],
        }
        if verbose:
            payload["status_groups"] = [
                {"provider": row[0], "status": row[1], "count": row[2]} for row in status_rows
            ]
        return payload

    def clear(
        self,
        *,
        provider: str | None = None,
        query_type: str | None = None,
        expired_only: bool = False,
    ) -> int:
        """Delete cache entries and return deleted row count."""

        clauses: list[str] = []
        params: list[Any] = []
        if provider:
            clauses.append("provider = ?")
            params.append(provider)
        if query_type:
            clauses.append("query_type = ?")
            params.append(query_type)
        if expired_only:
            clauses.append("expires_at <= ?")
            params.append(datetime.now(UTC).isoformat())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        try:
            with self._connect() as connection:
                cursor = connection.execute(
                    f"DELETE FROM enrichment_cache {where}",  # noqa: S608
                    params,
                )
                return cursor.rowcount
        except sqlite3.DatabaseError as exc:
            raise StorageError(f"Cache clear failed: {exc}") from exc

    def vacuum(self) -> None:
        """Compact the SQLite cache database."""

        try:
            with self._connect() as connection:
                cursor = connection.execute("VACUUM")
                cursor.close()
        except sqlite3.DatabaseError as exc:
            raise StorageError(f"Cache vacuum failed: {exc}") from exc

    def doctor(self) -> dict[str, Any]:
        """Validate cache integrity and schema-version compatibility."""

        try:
            with self._connect() as connection:
                cursor = connection.execute("PRAGMA quick_check")
                try:
                    quick_check = cursor.fetchone()
                finally:
                    cursor.close()
                cursor = connection.execute(
                    """
                    SELECT COUNT(*)
                    FROM sqlite_master
                    WHERE type = 'table' AND name = 'enrichment_cache'
                    """
                )
                try:
                    schema_exists = cursor.fetchone()[0] == 1
                finally:
                    cursor.close()
                unsupported_versions = 0
                if schema_exists:
                    cursor = connection.execute(
                        """
                        SELECT COUNT(*)
                        FROM enrichment_cache
                        WHERE schema_version != ?
                        """,
                        (SCHEMA_VERSION,),
                    )
                    try:
                        unsupported_versions = cursor.fetchone()[0]
                    finally:
                        cursor.close()
        except sqlite3.DatabaseError as exc:
            raise StorageError(f"Cache doctor failed: {exc}") from exc
        integrity = quick_check[0] if quick_check else "unavailable"
        return {
            "path": str(self.path),
            "ok": integrity == "ok" and schema_exists,
            "integrity": integrity,
            "schema_exists": schema_exists,
            "schema_version": SCHEMA_VERSION,
            "unsupported_schema_entries": unsupported_versions,
        }

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=5.0, isolation_level=None)
        try:
            cursor = connection.execute("PRAGMA busy_timeout=5000")
            cursor.close()
            cursor = connection.execute("PRAGMA foreign_keys=ON")
            cursor.close()
            yield connection
        finally:
            connection.close()

    def _ensure_schema(self, connection: sqlite3.Connection) -> None:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS enrichment_cache (
                cache_key TEXT PRIMARY KEY,
                provider TEXT NOT NULL,
                query_type TEXT NOT NULL,
                query_value TEXT NOT NULL,
                result TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                source_ttl INTEGER,
                status TEXT NOT NULL,
                error_class TEXT,
                schema_version INTEGER NOT NULL
            )
            """
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_cache_provider_type "
            "ON enrichment_cache(provider, query_type)"
        )


def cache_key(*, provider: str, query_type: str, query_value: str) -> str:
    """Create a stable cache key without embedding raw query values."""

    normalized = f"{provider}\0{query_type}\0{_safe_query_value(query_value).lower()}"
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _safe_query_value(value: str) -> str:
    sanitized = value.strip()
    if "://" in sanitized or "/" in sanitized:
        return hashlib.sha256(sanitized.encode("utf-8")).hexdigest()
    return sanitized


def _entry_from_row(row: sqlite3.Row | tuple[Any, ...]) -> CacheEntry:
    return CacheEntry(
        cache_key=str(row[0]),
        provider=str(row[1]),
        query_type=str(row[2]),
        query_value=str(row[3]),
        result=json.loads(str(row[4])),
        created_at=datetime.fromisoformat(str(row[5])),
        expires_at=datetime.fromisoformat(str(row[6])),
        source_ttl=int(row[7]) if row[7] is not None else None,
        status=str(row[8]),
        error_class=str(row[9]) if row[9] is not None else None,
        schema_version=int(row[10]),
    )
