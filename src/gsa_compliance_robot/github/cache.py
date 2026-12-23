"""SQLite-backed HTTP/GraphQL response cache and rate-limit tracker for GitHub API.

Designed to prevent GitHub primary and secondary rate-limit exhaustion during
organization-wide discovery and iterative GitOps curation:
- ``cache-first``: Serve unexpired entries directly from SQLite (0 network calls).
- ``revalidate``: Send ``If-None-Match`` / ``If-Modified-Since`` on REST GETs so
  ``304 Not Modified`` responses renew TTL without consuming primary rate-limit quota.
- ``offline``: Fail closed on cache miss to guarantee zero network calls.
- ``refresh``: Force live fetch and overwrite cached entry.

Tokens and ``Authorization`` headers are never persisted in SQLite.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

__all__ = [
    "CACHE_MODES",
    "DEFAULT_CACHE_TTL_SECONDS",
    "DEFAULT_RATE_LIMIT_FLOOR",
    "CacheEntry",
    "CacheMissError",
    "CacheMode",
    "CacheStats",
    "RateLimitExhaustedError",
    "RateLimitState",
    "SQLiteResponseCache",
]

CacheMode = Literal["cache-first", "revalidate", "refresh", "offline"]
CACHE_MODES: frozenset[str] = frozenset(
    {"cache-first", "revalidate", "refresh", "offline"}
)
DEFAULT_CACHE_TTL_SECONDS = 86400
DEFAULT_RATE_LIMIT_FLOOR = 100


class CacheMissError(RuntimeError):
    """Raised when the cache is operating in ``offline`` mode and a key is missing."""

    def __init__(self, method: str, url: str, cache_key: str) -> None:
        super().__init__(
            f"Offline cache miss for GitHub API {method} {url} (key={cache_key[:16]}...)"
        )
        self.method = method
        self.url = url
        self.cache_key = cache_key


class RateLimitExhaustedError(RuntimeError):
    """Raised when remaining GitHub API quota is at or below the configured safety floor."""

    def __init__(
        self,
        host: str,
        remaining: int,
        floor: int,
        reset_epoch: int | None = None,
    ) -> None:
        reset_msg = f", resets at epoch {reset_epoch}" if reset_epoch else ""
        super().__init__(
            f"GitHub API rate limit safety floor reached for {host}: "
            f"remaining={remaining} <= floor={floor}{reset_msg}"
        )
        self.host = host
        self.remaining = remaining
        self.floor = floor
        self.reset_epoch = reset_epoch


@dataclass(frozen=True)
class RateLimitState:
    """Snapshot of GitHub API rate-limit headers for a host/resource."""

    host: str
    resource: str
    limit: int
    remaining: int
    reset_epoch: int
    observed_at: float

    def as_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "resource": self.resource,
            "limit": self.limit,
            "remaining": self.remaining,
            "reset_epoch": self.reset_epoch,
            "observed_at": self.observed_at,
        }


@dataclass(frozen=True)
class CacheEntry:
    """Single cached REST or GraphQL response."""

    cache_key: str
    host: str
    method: str
    url: str
    status: int
    payload: Any
    etag: str | None
    last_modified: str | None
    fetched_at: float
    expires_at: float

    def is_expired(self, now: float | None = None) -> bool:
        current = time.time() if now is None else now
        return current >= self.expires_at


@dataclass(frozen=True)
class CacheStats:
    """Runtime and persisted cache metrics."""

    db_path: str
    hits: int
    misses: int
    revalidated_304: int
    writes: int
    total_entries: int
    expired_entries: int
    rate_limits: list[RateLimitState]

    def as_dict(self) -> dict[str, Any]:
        return {
            "db_path": self.db_path,
            "hits": self.hits,
            "misses": self.misses,
            "revalidated_304": self.revalidated_304,
            "writes": self.writes,
            "total_entries": self.total_entries,
            "expired_entries": self.expired_entries,
            "rate_limits": [rl.as_dict() for rl in self.rate_limits],
        }


def _header_get(headers: Any, name: str) -> str | None:
    if headers is None:
        return None
    if hasattr(headers, "get"):
        val = headers.get(name)
        if val is not None:
            return str(val)
        for k, v in headers.items() if hasattr(headers, "items") else ():
            if str(k).lower() == name.lower():
                return str(v)
    return None


class SQLiteResponseCache:
    """Deterministic SQLite response cache for GitHub REST and GraphQL requests."""

    def __init__(
        self,
        db_path: Path | str = Path(".cache/github_api_cache.sqlite3"),
        *,
        ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS,
        mode: CacheMode = "cache-first",
        clock: Any = time.time,
    ) -> None:
        if mode not in CACHE_MODES:
            raise ValueError(
                f"Invalid cache mode {mode!r}; expected one of {sorted(CACHE_MODES)}"
            )
        if ttl_seconds < 0:
            raise ValueError("ttl_seconds must be non-negative")
        self.db_path = Path(db_path)
        self.ttl_seconds = ttl_seconds
        self.mode: CacheMode = mode
        self._clock = clock
        self.hits = 0
        self.misses = 0
        self.revalidated_304 = 0
        self.writes = 0
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS http_cache (
                    cache_key TEXT PRIMARY KEY,
                    host TEXT NOT NULL,
                    method TEXT NOT NULL,
                    url TEXT NOT NULL,
                    request_fingerprint TEXT NOT NULL,
                    status INTEGER NOT NULL,
                    response_json TEXT NOT NULL,
                    etag TEXT,
                    last_modified TEXT,
                    fetched_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS rate_limits (
                    host TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    limit_val INTEGER NOT NULL,
                    remaining_val INTEGER NOT NULL,
                    reset_epoch INTEGER NOT NULL,
                    observed_at REAL NOT NULL,
                    PRIMARY KEY (host, resource)
                )
                """
            )

    @staticmethod
    def build_key(
        method: str,
        url: str,
        payload: dict[str, Any] | None = None,
    ) -> tuple[str, str]:
        """Return ``(cache_key, request_fingerprint)`` for a request."""
        norm_method = method.upper().strip()
        norm_url = url.strip()
        body_canonical = ""
        if payload is not None:
            body_canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        fingerprint = f"{norm_method} {norm_url} {body_canonical}".strip()
        digest = hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()
        return digest, fingerprint

    @staticmethod
    def is_cacheable(method: str, url: str) -> bool:
        """Return True for REST GETs and GraphQL POST queries."""
        norm_method = method.upper().strip()
        if norm_method == "GET":
            return True
        if norm_method == "POST" and url.rstrip("/").endswith("/graphql"):
            return True
        return False

    def get(
        self,
        cache_key: str,
        *,
        allow_expired: bool = False,
    ) -> CacheEntry | None:
        """Look up *cache_key* in SQLite."""
        now = float(self._clock())
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT cache_key, host, method, url, status, response_json,
                       etag, last_modified, fetched_at, expires_at
                FROM http_cache
                WHERE cache_key = ?
                """,
                (cache_key,),
            ).fetchone()
        if row is None:
            return None
        entry = CacheEntry(
            cache_key=row["cache_key"],
            host=row["host"],
            method=row["method"],
            url=row["url"],
            status=int(row["status"]),
            payload=json.loads(row["response_json"]),
            etag=row["etag"],
            last_modified=row["last_modified"],
            fetched_at=float(row["fetched_at"]),
            expires_at=float(row["expires_at"]),
        )
        if not allow_expired and entry.is_expired(now):
            return None
        return entry

    def put(
        self,
        *,
        cache_key: str,
        request_fingerprint: str,
        method: str,
        url: str,
        status: int,
        payload: Any,
        headers: Any = None,
        ttl_seconds: int | None = None,
    ) -> CacheEntry:
        """Persist a response in SQLite and record any rate-limit headers."""
        now = float(self._clock())
        ttl = self.ttl_seconds if ttl_seconds is None else ttl_seconds
        expires_at = now + float(ttl)
        parsed = urllib.parse.urlparse(url)
        host = parsed.netloc or "api.github.com"
        etag = _header_get(headers, "ETag")
        last_modified = _header_get(headers, "Last-Modified")
        serialized = json.dumps(payload, sort_keys=True)

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO http_cache (
                    cache_key, host, method, url, request_fingerprint,
                    status, response_json, etag, last_modified, fetched_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    status = excluded.status,
                    response_json = excluded.response_json,
                    etag = COALESCE(excluded.etag, http_cache.etag),
                    last_modified = COALESCE(excluded.last_modified, http_cache.last_modified),
                    fetched_at = excluded.fetched_at,
                    expires_at = excluded.expires_at
                """,
                (
                    cache_key,
                    host,
                    method.upper(),
                    url,
                    request_fingerprint,
                    status,
                    serialized,
                    etag,
                    last_modified,
                    now,
                    expires_at,
                ),
            )
        self.writes += 1
        if headers is not None:
            self.record_rate_limit(host, headers)
        return CacheEntry(
            cache_key=cache_key,
            host=host,
            method=method.upper(),
            url=url,
            status=status,
            payload=payload,
            etag=etag,
            last_modified=last_modified,
            fetched_at=now,
            expires_at=expires_at,
        )

    def touch(
        self,
        cache_key: str,
        *,
        headers: Any = None,
        ttl_seconds: int | None = None,
    ) -> CacheEntry | None:
        """Extend ``expires_at`` after a ``304 Not Modified`` revalidation."""
        now = float(self._clock())
        ttl = self.ttl_seconds if ttl_seconds is None else ttl_seconds
        expires_at = now + float(ttl)
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE http_cache
                SET expires_at = ?, fetched_at = ?
                WHERE cache_key = ?
                """,
                (expires_at, now, cache_key),
            )
        self.revalidated_304 += 1
        entry = self.get(cache_key, allow_expired=True)
        if entry is not None and headers is not None:
            self.record_rate_limit(entry.host, headers)
        return entry

    def record_rate_limit(self, host: str, headers: Any) -> RateLimitState | None:
        """Extract and store ``X-RateLimit-*`` headers if present."""
        rem_raw = _header_get(headers, "X-RateLimit-Remaining")
        if rem_raw is None:
            return None
        limit_raw = _header_get(headers, "X-RateLimit-Limit") or "5000"
        reset_raw = _header_get(headers, "X-RateLimit-Reset") or "0"
        resource = _header_get(headers, "X-RateLimit-Resource") or "core"
        try:
            limit_val = int(limit_raw)
            remaining_val = int(rem_raw)
            reset_epoch = int(float(reset_raw))
        except ValueError:
            return None
        now = float(self._clock())
        state = RateLimitState(
            host=host,
            resource=resource,
            limit=limit_val,
            remaining=remaining_val,
            reset_epoch=reset_epoch,
            observed_at=now,
        )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO rate_limits (
                    host, resource, limit_val, remaining_val, reset_epoch, observed_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(host, resource) DO UPDATE SET
                    limit_val = excluded.limit_val,
                    remaining_val = excluded.remaining_val,
                    reset_epoch = excluded.reset_epoch,
                    observed_at = excluded.observed_at
                """,
                (host, resource, limit_val, remaining_val, reset_epoch, now),
            )
        return state

    def latest_rate_limit(
        self, host: str = "api.github.com", resource: str = "core"
    ) -> RateLimitState | None:
        """Return the latest recorded rate-limit state for *(host, resource)*."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT host, resource, limit_val, remaining_val, reset_epoch, observed_at
                FROM rate_limits
                WHERE host = ? AND resource = ?
                """,
                (host, resource),
            ).fetchone()
        if row is None:
            return None
        return RateLimitState(
            host=row["host"],
            resource=row["resource"],
            limit=int(row["limit_val"]),
            remaining=int(row["remaining_val"]),
            reset_epoch=int(row["reset_epoch"]),
            observed_at=float(row["observed_at"]),
        )

    def stats(self) -> CacheStats:
        """Return summary statistics for the SQLite cache and rate limits."""
        now = float(self._clock())
        with self._connect() as conn:
            total_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM http_cache"
            ).fetchone()
            expired_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM http_cache WHERE expires_at <= ?",
                (now,),
            ).fetchone()
            rl_rows = conn.execute(
                """
                SELECT host, resource, limit_val, remaining_val, reset_epoch, observed_at
                FROM rate_limits
                ORDER BY host, resource
                """
            ).fetchall()
        rate_limits = [
            RateLimitState(
                host=r["host"],
                resource=r["resource"],
                limit=int(r["limit_val"]),
                remaining=int(r["remaining_val"]),
                reset_epoch=int(r["reset_epoch"]),
                observed_at=float(r["observed_at"]),
            )
            for r in rl_rows
        ]
        return CacheStats(
            db_path=str(self.db_path),
            hits=self.hits,
            misses=self.misses,
            revalidated_304=self.revalidated_304,
            writes=self.writes,
            total_entries=int(total_row["cnt"]) if total_row else 0,
            expired_entries=int(expired_row["cnt"]) if expired_row else 0,
            rate_limits=rate_limits,
        )

    def clear(self) -> None:
        """Delete all cached responses."""
        with self._connect() as conn:
            conn.execute("DELETE FROM http_cache")
