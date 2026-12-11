"""Shared in-memory token utilities for GitHub session/authentication code."""

from __future__ import annotations

import hashlib
import re

__all__ = ["GitHubSessionError", "normalize_token", "token_fingerprint"]


class GitHubSessionError(RuntimeError):
    """Raised for a session or authentication failure without exposing secrets."""


_MIN_TOKEN_LENGTH = 8
_TOKEN_RE = re.compile(rf"^[A-Za-z0-9_.~+/=-]{{{_MIN_TOKEN_LENGTH},}}$")
_BEARER_RE = re.compile(r"^Bearer\s+", re.IGNORECASE)


def token_fingerprint(token: str) -> str:
    """Return a short SHA-256 fingerprint suitable for audit logs."""

    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:12]


def normalize_token(raw: str, source: str) -> str:
    """Normalize a token while keeping token material out of errors."""

    token = _BEARER_RE.sub("", (raw or "").strip())
    if not token:
        raise GitHubSessionError(f"{source} produced an empty token")
    if not _TOKEN_RE.fullmatch(token):
        raise GitHubSessionError(f"{source} produced an invalid token")
    return token
