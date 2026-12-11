"""GitHub session and authentication keywords built on :class:`GitHubClient`.

The session stores tokens only in memory, registers them with the kit's redaction
listener, and never logs token values. The Robot resource also keeps a
RequestsLibrary-compatible session so existing ``GET On Session`` keywords can be
migrated incrementally to client-backed keywords.

GitHub App JWT support is an optional extra::

    pip install 'gsa-compliance-robot[github-app]'
"""

from __future__ import annotations

import logging
import os
import re
import subprocess
from collections.abc import Callable, Collection
from dataclasses import dataclass
from typing import Any

from gsa_compliance_robot.github.app_auth import (
    generate_github_app_jwt,
    get_installation_token,
)
from gsa_compliance_robot.github.client import (
    API_HOST,
    API_ROOT,
    GitHubClient,
    validate_github_api_url,
)
from gsa_compliance_robot.github.token_utils import (
    GitHubSessionError,
    normalize_token,
    token_fingerprint,
)
from gsa_compliance_robot.redaction import register_secret

__all__ = [
    "DEFAULT_GITHUB_API_URL",
    "GitHubSession",
    "GitHubSessionError",
    "SessionInfo",
    "generate_github_app_jwt",
    "get_installation_token",
    "token_fingerprint",
]

_LOGGER = logging.getLogger(__name__)
_DEFAULT_API_URL = API_ROOT
DEFAULT_GITHUB_API_URL = API_ROOT
_DEFAULT_GH_TIMEOUT = 15


def _normalize_token(raw: str, source: str) -> str:
    return normalize_token(raw, source)


@dataclass(frozen=True)
class SessionInfo:
    """Non-secret metadata for an initialized GitHub session."""

    session_name: str
    api_url: str
    auth_method: str
    token_fingerprint: str

    def as_dict(self) -> dict[str, str]:
        return {
            "session_name": self.session_name,
            "api_url": self.api_url,
            "auth_method": self.auth_method,
            "token_fingerprint": self.token_fingerprint,
        }


class GitHubSession:
    """Robot/Python GitHub session manager over :class:`GitHubClient`.

    Tokens are held only in process memory and are never included in return
    values, log messages, or exception messages. Use ``session_info`` to obtain
    a non-secret fingerprint for audit evidence.
    """

    ROBOT_LIBRARY_SCOPE = "GLOBAL"

    def __init__(
        self,
        *,
        api_url: str | None = None,
        enterprise_hosts: Collection[str] | None = None,
        user_agent: str = "gsa-compliance-robot-session",
        client_factory: Callable[[str], GitHubClient] | None = None,
        requests_adapter: Any | None = None,
        gh_token_runner: Callable[[], str] | None = None,
    ) -> None:
        env_api_url = os.environ.get("GITHUB_API_URL", "").strip()
        self._api_url = (api_url or env_api_url or _DEFAULT_API_URL).rstrip("/")
        if enterprise_hosts is None:
            enterprise_hosts = os.environ.get("GITHUB_ENTERPRISE_HOSTS", "")
        if isinstance(enterprise_hosts, str):
            enterprise_hosts = enterprise_hosts.split(",")
        self._enterprise_hosts = frozenset(
            host.strip() for host in enterprise_hosts if host.strip()
        )
        self._user_agent = user_agent
        self._client_factory = client_factory
        self._requests_adapter = requests_adapter
        self._gh_token_runner = gh_token_runner
        self._clients: dict[str, GitHubClient] = {}
        self._info: dict[str, SessionInfo] = {}

    def _allowed_hosts(self) -> frozenset[str]:
        return self._enterprise_hosts | {API_HOST}

    def _validate_api_url(self, api_url: str) -> str:
        cleaned = (api_url or _DEFAULT_API_URL).rstrip("/")
        validate_github_api_url(
            cleaned,
            allowed_hosts=self._allowed_hosts(),
            allow_query=False,
        )
        return cleaned

    def _new_client(self, token: str, api_url: str) -> GitHubClient:
        if self._client_factory is not None:
            return self._client_factory(token)
        return GitHubClient(
            token=token,
            user_agent=self._user_agent,
            api_root=api_url,
            allowed_hosts=self._allowed_hosts(),
        )

    def _token_from_environment(self, token_env: str, org: str = "") -> str:
        default_name = (token_env or "GITHUB_TOKEN").strip()
        names: list[str] = []
        if org.strip():
            suffix = re.sub(r"[^A-Za-z0-9]", "_", org.strip()).upper()
            names.append(f"{default_name}_{suffix}")
        names.append(default_name)
        for name in names:
            value = os.environ.get(name, "")
            if value:
                return _normalize_token(value, f"Environment variable {name}")
        raise GitHubSessionError(f"Environment variable {names[-1]} is not set")

    def _run_gh_auth_token(self) -> str:
        if self._gh_token_runner is not None:
            return self._gh_token_runner()
        try:
            completed = subprocess.run(
                ["gh", "auth", "token"],
                capture_output=True,
                text=True,
                timeout=_DEFAULT_GH_TIMEOUT,
                check=False,
            )
        except FileNotFoundError as exc:
            raise GitHubSessionError("GitHub CLI (gh) is not installed") from exc
        except subprocess.TimeoutExpired as exc:
            raise GitHubSessionError("gh auth token timed out") from exc
        if completed.returncode != 0:
            raise GitHubSessionError(
                f"gh auth token failed with exit code {completed.returncode}"
            )
        return completed.stdout

    def _token_from_gh(self) -> str:
        return _normalize_token(self._run_gh_auth_token(), "gh auth token")

    def _get_requests_adapter(self) -> Any:
        if self._requests_adapter is not None:
            return self._requests_adapter
        try:
            from robot.libraries.BuiltIn import BuiltIn

            return BuiltIn().get_library_instance("RequestsLibrary")
        except Exception as exc:
            raise GitHubSessionError(
                "RequestsLibrary must be imported before initializing a GitHub session"
            ) from exc

    def _create_requests_session(
        self,
        session_name: str,
        api_url: str,
        token: str,
    ) -> None:
        """Create the compatibility session without logging Authorization.

        RequestsLibrary logs headers at INFO. It therefore receives only
        non-secret headers at creation time; Authorization is attached to the
        returned session object afterwards.
        """

        adapter = self._get_requests_adapter()
        safe_headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": self._user_agent,
        }
        session = adapter.create_session(
            alias=session_name,
            url=api_url,
            headers=safe_headers,
            verify=True,
        )
        if session is None or not hasattr(session, "headers"):
            raise GitHubSessionError(
                "RequestsLibrary did not return a configurable session"
            )
        session.headers["Authorization"] = f"Bearer {token}"

    def _initialize_with_token(
        self,
        session_name: str,
        token: str,
        *,
        auth_method: str,
        api_url: str,
        requests_session: bool,
    ) -> str:
        name = (session_name or "github_session").strip()
        if not name:
            raise GitHubSessionError("Session name is required")
        clean_token = _normalize_token(token, auth_method)
        clean_api_url = self._validate_api_url(api_url or self._api_url)
        fingerprint = token_fingerprint(clean_token)
        register_secret(clean_token)

        client = self._new_client(clean_token, clean_api_url)
        info = SessionInfo(
            session_name=name,
            api_url=clean_api_url,
            auth_method=auth_method,
            token_fingerprint=fingerprint,
        )
        self._clients[name] = client
        self._info[name] = info
        try:
            if requests_session:
                self._create_requests_session(name, clean_api_url, clean_token)
        except Exception:
            self._clients.pop(name, None)
            self._info.pop(name, None)
            raise
        _LOGGER.info(
            "GitHub session initialized: name=%s method=%s api=%s fingerprint=%s",
            name,
            auth_method,
            clean_api_url,
            fingerprint,
        )
        return name

    def initialize_github_session(
        self,
        session_name: str = "github_session",
        org: str = "",
        token_env: str = "GITHUB_TOKEN",
        api_url: str | None = None,
        requests_session: bool = True,
    ) -> str:
        """Initialize a session using a PAT from ``token_env``.

        When ``org`` is supplied, ``<token_env>_<ORG>`` is preferred over the
        unsuffixed variable, matching the generic organization-token convention.
        """

        token = self._token_from_environment(token_env, org)
        return self._initialize_with_token(
            session_name,
            token,
            auth_method="pat",
            api_url=api_url,
            requests_session=requests_session,
        )

    def initialize_github_session_auto(
        self,
        session_name: str = "github_session",
        org: str = "",
        auth_method: str = "",
        token_env: str = "GITHUB_TOKEN",
        api_url: str | None = None,
        requests_session: bool = True,
        installation_id: str | int = "",
        app_id: str | int = "",
    ) -> str:
        """Initialize using ``AUTH_METHOD`` or token-environment auto-detection.

        Supported methods are ``PAT``, ``GH``, ``GITHUB_APP``, and ``AUTO``.
        OAuth-specific flows are intentionally deferred; pass an OAuth token
        through a named token environment with ``PAT`` instead.
        """

        method = (auth_method or os.environ.get("AUTH_METHOD", "AUTO")).strip().upper()
        if method in {"GITHUB_APP", "APP"}:
            return self.initialize_github_session_with_installation_token(
                session_name=session_name,
                installation_id=installation_id,
                app_id=app_id,
                api_url=api_url,
                requests_session=requests_session,
            )
        if method == "GH":
            try:
                token = self._token_from_gh()
            except GitHubSessionError:
                token = self._token_from_environment(token_env, org)
            return self._initialize_with_token(
                session_name,
                token,
                auth_method="gh",
                api_url=api_url,
                requests_session=requests_session,
            )
        if method in {"OAUTH", "ENTERPRISE"}:
            raise GitHubSessionError(
                f"AUTH_METHOD={method} is not supported; use a token environment"
            )
        if method not in {"", "AUTO", "PAT", "TOKEN"}:
            raise GitHubSessionError(f"Unsupported AUTH_METHOD: {method}")

        try:
            token = self._token_from_environment(token_env, org)
            method_name = "pat"
        except GitHubSessionError:
            if method not in {"", "AUTO"}:
                raise
            token = self._token_from_gh()
            method_name = "gh"
        return self._initialize_with_token(
            session_name,
            token,
            auth_method=method_name,
            api_url=api_url,
            requests_session=requests_session,
        )

    def initialize_github_session_with_installation_token(
        self,
        session_name: str = "github_session",
        installation_id: str | int = "",
        app_id: str | int = "",
        private_key: str | None = None,
        api_url: str | None = None,
        requests_session: bool = True,
    ) -> str:
        """Initialize with a GitHub App installation token.

        The private key should come from ``GITHUB_APP_PRIVATE_KEY`` or
        ``GITHUB_APP_PRIVATE_KEY_PATH``. Robot callers should use environment
        variables rather than passing private-key content as a keyword argument.
        """

        resolved_installation_id = installation_id or os.environ.get(
            "GITHUB_APP_INSTALLATION_ID", ""
        )
        resolved_app_id = app_id or os.environ.get("GITHUB_APP_ID", "")
        token = get_installation_token(
            resolved_installation_id,
            app_id=resolved_app_id,
            private_key=private_key,
            api_url=api_url or self._api_url,
            enterprise_hosts=self._allowed_hosts(),
            user_agent=self._user_agent,
        )
        return self._initialize_with_token(
            session_name,
            token,
            auth_method="github_app",
            api_url=api_url,
            requests_session=requests_session,
        )

    def _require_client(self, session_name: str) -> GitHubClient:
        name = session_name or "github_session"
        try:
            return self._clients[name]
        except KeyError as exc:
            raise GitHubSessionError(
                f"GitHub session '{name}' is not initialized"
            ) from exc

    def execute_graphql_query(
        self,
        query: str,
        variables: dict[str, Any] | None = None,
        session_name: str = "github_session",
    ) -> dict[str, Any]:
        """Execute a GraphQL query and return its ``data`` object."""

        client = self._require_client(session_name)
        response = client.graphql(query, variables)
        if not isinstance(response, dict):
            raise GitHubSessionError("GitHub GraphQL returned a non-object response")
        errors = response.get("errors") or []
        if errors:
            raise GitHubSessionError(f"GitHub GraphQL returned {len(errors)} error(s)")
        data = response.get("data")
        if not isinstance(data, dict):
            raise GitHubSessionError("GitHub GraphQL response is missing data")
        return data

    def session_info(self, session_name: str = "github_session") -> dict[str, str]:
        """Return non-secret metadata for one initialized session."""

        try:
            return self._info[session_name].as_dict()
        except KeyError as exc:
            raise GitHubSessionError(
                f"GitHub session '{session_name}' is not initialized"
            ) from exc

    def cleanup_github_session(self, session_name: str = "") -> None:
        """Clear in-memory clients and RequestsLibrary sessions."""

        if session_name:
            self._clients.pop(session_name, None)
            self._info.pop(session_name, None)
        else:
            self._clients.clear()
            self._info.clear()
        if self._requests_adapter is not None:
            self._requests_adapter.delete_all_sessions()
            return
        try:
            self._get_requests_adapter().delete_all_sessions()
        except GitHubSessionError as exc:
            # Cleanup is safe when RequestsLibrary was never imported.
            _LOGGER.debug("RequestsLibrary session cleanup skipped: %s", exc)
