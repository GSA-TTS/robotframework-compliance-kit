"""Offline helpers for the GitHub session Robot smoke test."""

from __future__ import annotations

import os


def set_fake_github_token(name: str = "GITHUB_TOKEN") -> None:
    """Set a clearly fake token without returning or logging its value."""
    os.environ[name] = "ghp_" + "a" * 36
