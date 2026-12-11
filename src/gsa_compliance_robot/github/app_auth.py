"""GitHub App authentication helpers using the optional ``github-app`` extra."""

from __future__ import annotations

import os
import time
from collections.abc import Collection
from pathlib import Path

from gsa_compliance_robot.github.client import (
    API_HOST,
    API_ROOT,
    GitHubClient,
    validate_github_api_url,
)
from gsa_compliance_robot.github.token_utils import (
    GitHubSessionError,
    normalize_token,
)
from gsa_compliance_robot.redaction import register_secret

__all__ = ["generate_github_app_jwt", "get_installation_token"]


def _private_key_bytes(private_key: str) -> bytes:
    if "-----BEGIN" in private_key:
        return private_key.replace("\\n", "\n").encode("utf-8")
    key_path = Path(private_key).expanduser()
    if not key_path.is_file():
        raise GitHubSessionError("GitHub App private key file was not found")
    return key_path.read_bytes()


def generate_github_app_jwt(
    app_id: str | int | None = None,
    private_key: str | None = None,
) -> str:
    """Generate a short-lived GitHub App JWT using the optional extra.

    ``private_key`` may be PEM content or a file path. When omitted, the
    ``GITHUB_APP_PRIVATE_KEY`` or ``GITHUB_APP_PRIVATE_KEY_PATH`` environment
    variable is used. The generated JWT is registered with the redaction listener.
    """

    try:
        import jwt
        from cryptography.hazmat.primitives import serialization
    except ImportError as exc:
        raise GitHubSessionError(
            "GitHub App JWT support requires the 'github-app' extra "
            "(gsa-compliance-robot[github-app])"
        ) from exc

    resolved_app_id = app_id or os.environ.get("GITHUB_APP_ID", "")
    if not resolved_app_id:
        raise GitHubSessionError("GitHub App ID is required")
    try:
        numeric_app_id = int(resolved_app_id)
    except (TypeError, ValueError) as exc:
        raise GitHubSessionError("GitHub App ID must be numeric") from exc

    resolved_key = (
        private_key
        or os.environ.get("GITHUB_APP_PRIVATE_KEY", "")
        or os.environ.get("GITHUB_APP_PRIVATE_KEY_PATH", "")
    )
    if not resolved_key:
        raise GitHubSessionError("GitHub App private key is required")

    try:
        key_object = serialization.load_pem_private_key(
            _private_key_bytes(resolved_key), password=None
        )
    except GitHubSessionError:
        raise
    except (OSError, TypeError, ValueError) as exc:
        raise GitHubSessionError("GitHub App private key could not be loaded") from exc

    now = int(time.time())
    payload = {
        "iat": now - 60,
        "exp": now + 300,
        "iss": str(numeric_app_id),
    }
    try:
        token = jwt.encode(payload, key_object, algorithm="RS256")
    except Exception as exc:  # PyJWT raises several backend-specific exception types.
        raise GitHubSessionError("GitHub App JWT generation failed") from exc
    register_secret(token)
    return token


def get_installation_token(
    installation_id: str | int,
    *,
    app_id: str | int | None = None,
    private_key: str | None = None,
    client: GitHubClient | None = None,
    api_url: str = API_ROOT,
    enterprise_hosts: Collection[str] | None = None,
    user_agent: str = "gsa-compliance-robot-session",
) -> str:
    """Create a GitHub App installation token and register it for redaction."""

    if installation_id is None or not str(installation_id).strip():
        raise GitHubSessionError("GitHub App installation ID is required")
    try:
        numeric_installation_id = int(str(installation_id).strip())
    except (TypeError, ValueError) as exc:
        raise GitHubSessionError("GitHub App installation ID must be numeric") from exc
    if numeric_installation_id <= 0:
        raise GitHubSessionError("GitHub App installation ID must be positive")
    jwt_token = generate_github_app_jwt(app_id=app_id, private_key=private_key)
    if client is None:
        allowed_hosts = frozenset(enterprise_hosts or ()) | {API_HOST}
        clean_api_url = api_url.rstrip("/")
        validate_github_api_url(
            clean_api_url,
            allowed_hosts=allowed_hosts,
            allow_query=False,
        )
        client = GitHubClient(
            token=jwt_token,
            user_agent=user_agent,
            api_root=clean_api_url,
            allowed_hosts=allowed_hosts,
        )
    response = client.post(
        f"{client.api_root}/app/installations/{numeric_installation_id}/access_tokens",
        {},
    )
    raw_token = response.get("token", "") if isinstance(response, dict) else ""
    token = normalize_token(raw_token, "GitHub App installation-token response")
    register_secret(token)
    return token
