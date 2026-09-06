"""On-disk SQLite cache for vuln-data API responses.

Keeps the pipeline deterministic and offline-friendly: once an OSV/EPSS/KEV
response is cached, re-runs (and CI) need no network. Entries carry a fetch
timestamp so callers can honor a TTL.
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Optional


class HTTPCache:
    """A tiny (namespace, key) -> JSON store backed by SQLite."""

    def __init__(self, path: str | Path = ".reachlm_cache.sqlite"):
        self.path = str(path)
        self._conn = sqlite3.connect(self.path)
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS cache (
                namespace TEXT NOT NULL,
                key       TEXT NOT NULL,
                value     TEXT NOT NULL,
                fetched_at REAL NOT NULL,
                PRIMARY KEY (namespace, key)
            )
            """
        )
        self._conn.commit()

    def get(
        self, namespace: str, key: str, ttl_seconds: Optional[int] = None
    ) -> Optional[Any]:
        """Return cached value, or None if absent or expired past `ttl_seconds`."""
        row = self._conn.execute(
            "SELECT value, fetched_at FROM cache WHERE namespace = ? AND key = ?",
            (namespace, key),
        ).fetchone()
        if row is None:
            return None
        value, fetched_at = row
        if ttl_seconds is not None and (time.time() - fetched_at) > ttl_seconds:
            return None
        return json.loads(value)

    def set(self, namespace: str, key: str, value: Any) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO cache (namespace, key, value, fetched_at) "
            "VALUES (?, ?, ?, ?)",
            (namespace, key, json.dumps(value), time.time()),
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "HTTPCache":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
