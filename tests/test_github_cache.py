"""Tests for SQLiteResponseCache and cache-aware GitHubClient."""

from __future__ import annotations

import email.message
import io
import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest
from gsa_compliance_robot.github.cache import (
    CacheMissError,
    RateLimitExhaustedError,
    SQLiteResponseCache,
)
from gsa_compliance_robot.github.client import GitHubClient


class _FakeHTTPResponse:
    def __init__(
        self,
        payload: Any,
        *,
        status: int = 200,
        headers: dict[str, str] | None = None,
    ) -> None:
        self._body = json.dumps(payload).encode("utf-8")
        self.status = status
        msg = email.message.Message()
        for k, v in (headers or {}).items():
            msg[k] = v
        self.headers = msg

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def test_cache_first_serves_rest_and_graphql_without_second_network_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[urllib.request.Request] = []

    def fake_urlopen(
        req: urllib.request.Request, timeout: int = 30
    ) -> _FakeHTTPResponse:
        calls.append(req)
        return _FakeHTTPResponse(
            {"ok": True, "call": len(calls)},
            headers={
                "ETag": '"etag-v1"',
                "X-RateLimit-Limit": "5000",
                "X-RateLimit-Remaining": "4990",
                "X-RateLimit-Reset": "1900000000",
            },
        )

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    cache = SQLiteResponseCache(
        tmp_path / "cache.sqlite3", ttl_seconds=3600, mode="cache-first"
    )
    client = GitHubClient(token="ghp_test", cache=cache)

    first = client.get("https://api.github.com/orgs/GSA-TTS")
    second = client.get("https://api.github.com/orgs/GSA-TTS")
    assert first == {"ok": True, "call": 1}
    assert second == {"ok": True, "call": 1}
    assert len(calls) == 1

    gql_first = client.graphql("query { viewer { login } }", {"org": "GSA-TTS"})
    gql_second = client.graphql("query { viewer { login } }", {"org": "GSA-TTS"})
    assert gql_first == {"ok": True, "call": 2}
    assert gql_second == {"ok": True, "call": 2}
    assert len(calls) == 2

    stats = cache.stats()
    assert stats.hits == 2
    assert stats.misses == 2
    assert stats.writes == 2
    assert stats.total_entries == 2
    assert stats.rate_limits[0].remaining == 4990


def test_revalidate_mode_sends_etag_and_handles_304_not_modified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 1000.0
    seen_if_none_match: list[str | None] = []

    def fake_urlopen(
        req: urllib.request.Request, timeout: int = 30
    ) -> _FakeHTTPResponse:
        inm = req.get_header("If-none-match") or req.headers.get("If-None-Match")
        seen_if_none_match.append(inm)
        if inm == '"etag-teams-1"':
            hdrs = email.message.Message()
            hdrs["X-RateLimit-Limit"] = "5000"
            hdrs["X-RateLimit-Remaining"] = "4999"
            hdrs["X-RateLimit-Reset"] = "1900000000"
            raise urllib.error.HTTPError(
                req.full_url,
                304,
                "Not Modified",
                hdrs,
                io.BytesIO(b""),
            )
        return _FakeHTTPResponse(
            [{"slug": "tts-admins"}],
            headers={"ETag": '"etag-teams-1"'},
        )

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    cache = SQLiteResponseCache(
        tmp_path / "cache.sqlite3",
        ttl_seconds=60,
        mode="revalidate",
        clock=lambda: now,
    )
    client = GitHubClient(token="ghp_test", cache=cache)

    res1 = client.get("https://api.github.com/orgs/GSA-TTS/teams")
    assert res1 == [{"slug": "tts-admins"}]
    assert seen_if_none_match == [None]

    # Advance clock past initial TTL and revalidate with 304
    now = 2000.0
    res2 = client.get("https://api.github.com/orgs/GSA-TTS/teams")
    assert res2 == [{"slug": "tts-admins"}]
    assert seen_if_none_match == [None, '"etag-teams-1"']
    assert cache.stats().revalidated_304 == 1


def test_offline_mode_never_touches_network_and_fails_closed_on_miss(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbid_network(*args: object, **kwargs: object) -> None:
        raise AssertionError("Network must not be called in offline mode")

    cache = SQLiteResponseCache(
        tmp_path / "cache.sqlite3", ttl_seconds=60, mode="offline"
    )
    key, fp = cache.build_key(
        "GET", "https://api.github.com/orgs/GSA-TTS/members", None
    )
    cache.put(
        cache_key=key,
        request_fingerprint=fp,
        method="GET",
        url="https://api.github.com/orgs/GSA-TTS/members",
        status=200,
        payload=[{"login": "alice"}],
    )

    monkeypatch.setattr(urllib.request, "urlopen", forbid_network)
    client = GitHubClient(token="ghp_test", cache=cache)

    assert client.get("https://api.github.com/orgs/GSA-TTS/members") == [
        {"login": "alice"}
    ]
    with pytest.raises(CacheMissError):
        client.get("https://api.github.com/orgs/GSA-TTS/teams")


def test_rate_limit_floor_raises_when_remaining_drops_to_or_below_floor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_urlopen(
        req: urllib.request.Request, timeout: int = 30
    ) -> _FakeHTTPResponse:
        return _FakeHTTPResponse(
            {"ok": True},
            headers={
                "X-RateLimit-Limit": "5000",
                "X-RateLimit-Remaining": "50",
                "X-RateLimit-Reset": "1900001234",
            },
        )

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    cache = SQLiteResponseCache(tmp_path / "cache.sqlite3", mode="refresh")
    client = GitHubClient(token="ghp_test", cache=cache, rate_limit_floor=100)

    with pytest.raises(RateLimitExhaustedError) as exc_info:
        client.get("https://api.github.com/orgs/GSA-TTS")
    assert exc_info.value.remaining == 50
    assert exc_info.value.floor == 100
    assert exc_info.value.reset_epoch == 1900001234
