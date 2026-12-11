from __future__ import annotations

import logging
import subprocess
from typing import Any
from unittest.mock import patch

import pytest

from gsa_compliance_robot.github import session as session_module
from gsa_compliance_robot.github.client import (
    API_ROOT,
    GitHubClient,
    validate_github_api_url,
)
from gsa_compliance_robot.github.session import (
    GitHubSession,
    GitHubSessionError,
    token_fingerprint,
)


class _FakeClient:
    def __init__(self, token: str = "", api_root: str = API_ROOT) -> None:
        self.token = token
        self.api_root = api_root
        self.graphql_calls: list[tuple[str, dict[str, Any] | None]] = []
        self.graphql_response: dict[str, Any] = {"data": {"ok": True}}

    def graphql(
        self, query: str, variables: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        self.graphql_calls.append((query, variables))
        return self.graphql_response


class _FakeSession:
    def __init__(self) -> None:
        self.headers: dict[str, str] = {}


class _FakeRequestsAdapter:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.session = _FakeSession()
        self.deleted = False

    def create_session(self, **kwargs: Any) -> _FakeSession:
        self.calls.append(kwargs)
        return self.session

    def delete_all_sessions(self) -> None:
        self.deleted = True


def _fake_pat(char: str = "a") -> str:
    return "ghp_" + char * 36


def test_validate_github_api_url_explicit_enterprise_allowlist():
    assert validate_github_api_url(f"{API_ROOT}/user") == f"{API_ROOT}/user"
    enterprise = "https://github.example.com/api/v3"
    assert (
        validate_github_api_url(enterprise, allowed_hosts={"github.example.com"})
        == enterprise
    )
    with pytest.raises(ValueError, match="host"):
        validate_github_api_url("https://evil.example.net/api/v3")
    with pytest.raises(ValueError, match="scheme"):
        validate_github_api_url("http://api.github.com")

    client = GitHubClient(
        "token",
        api_root=enterprise,
        allowed_hosts={"github.example.com"},
    )
    assert client.api_root == enterprise
    with pytest.raises(ValueError, match="host"):
        GitHubClient("token", api_root="https://evil.example.net")


def test_pat_session_sets_requests_authorization_after_safe_create(monkeypatch, caplog):
    token = _fake_pat()
    monkeypatch.setenv("GITHUB_TOKEN", token)
    adapter = _FakeRequestsAdapter()
    clients: list[_FakeClient] = []

    def factory(client_token: str) -> _FakeClient:
        client = _FakeClient(client_token)
        clients.append(client)
        return client

    caplog.set_level(logging.INFO)
    session = GitHubSession(client_factory=factory, requests_adapter=adapter)
    assert session.initialize_github_session("compat") == "compat"

    assert clients[0].token == token
    assert len(adapter.calls) == 1
    assert "Authorization" not in adapter.calls[0]["headers"]
    assert adapter.session.headers["Authorization"] == f"Bearer {token}"
    info = session.session_info("compat")
    assert info["auth_method"] == "pat"
    assert info["token_fingerprint"] == token_fingerprint(token)
    assert token not in caplog.text
    assert token not in str(adapter.calls)

    session.cleanup_github_session("compat")
    assert adapter.deleted is True
    with pytest.raises(GitHubSessionError, match="not initialized"):
        session.session_info("compat")


def test_org_token_is_preferred(monkeypatch):
    org_token = _fake_pat("b")
    default_token = _fake_pat("c")
    monkeypatch.setenv("GITHUB_TOKEN", default_token)
    monkeypatch.setenv("GITHUB_TOKEN_GSA_TTS", org_token)
    seen: list[str] = []
    session = GitHubSession(
        client_factory=lambda token: seen.append(token) or _FakeClient(token),
        requests_adapter=_FakeRequestsAdapter(),
    )
    session.initialize_github_session("org", org="GSA-TTS")
    assert seen == [org_token]


def test_auto_uses_environment_then_gh_and_reports_safe_errors(monkeypatch):
    env_token = _fake_pat("d")
    gh_token = _fake_pat("e")
    seen: list[str] = []

    def factory(token: str) -> _FakeClient:
        seen.append(token)
        return _FakeClient(token)

    monkeypatch.setenv("GITHUB_TOKEN", env_token)
    session = GitHubSession(
        client_factory=factory,
        requests_adapter=_FakeRequestsAdapter(),
        gh_token_runner=lambda: gh_token,
    )
    session.initialize_github_session_auto("auto")
    assert seen[-1] == env_token

    monkeypatch.delenv("GITHUB_TOKEN")
    session.initialize_github_session_auto("auto-gh")
    assert seen[-1] == gh_token

    def fail_gh() -> str:
        raise GitHubSessionError("gh unavailable")

    missing = GitHubSession(
        client_factory=factory,
        requests_adapter=_FakeRequestsAdapter(),
        gh_token_runner=fail_gh,
    )
    with pytest.raises(GitHubSessionError, match="gh unavailable"):
        missing.initialize_github_session_auto("missing")


def test_gh_method_falls_back_to_environment(monkeypatch):
    env_token = _fake_pat("f")
    monkeypatch.setenv("GITHUB_TOKEN", env_token)
    seen: list[str] = []

    def fail_gh() -> str:
        raise GitHubSessionError("gh unavailable")

    session = GitHubSession(
        client_factory=lambda token: seen.append(token) or _FakeClient(token),
        requests_adapter=_FakeRequestsAdapter(),
        gh_token_runner=fail_gh,
    )
    session.initialize_github_session_auto("fallback", auth_method="GH")
    assert seen == [env_token]


def test_auto_rejects_oauth_and_unknown_methods(monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    session = GitHubSession(
        client_factory=lambda token: _FakeClient(token),
        requests_adapter=_FakeRequestsAdapter(),
    )
    with pytest.raises(GitHubSessionError, match="OAUTH"):
        session.initialize_github_session_auto(auth_method="OAUTH")
    with pytest.raises(GitHubSessionError, match="Unsupported"):
        session.initialize_github_session_auto(auth_method="SOMETHING_ELSE")


def test_graphql_returns_data_and_fails_on_graphql_errors():
    client = _FakeClient()
    session = GitHubSession(
        client_factory=lambda token: client,
        requests_adapter=_FakeRequestsAdapter(),
    )
    session._initialize_with_token(
        "graphql",
        _fake_pat(),
        auth_method="test",
        api_url=API_ROOT,
        requests_session=False,
    )
    data = session.execute_graphql_query(
        "query($owner: String!) { viewer { login } }",
        {"owner": "GSA-TTS"},
        "graphql",
    )
    assert data == {"ok": True}
    assert client.graphql_calls == [
        ("query($owner: String!) { viewer { login } }", {"owner": "GSA-TTS"})
    ]

    client.graphql_response = {"errors": [{"message": "bad query"}]}
    with pytest.raises(GitHubSessionError, match="1 error"):
        session.execute_graphql_query("bad", session_name="graphql")
    with pytest.raises(GitHubSessionError, match="not initialized"):
        session.execute_graphql_query("query { viewer { login } }")


def test_session_requests_failure_rolls_back_state(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", _fake_pat())

    class BrokenAdapter(_FakeRequestsAdapter):
        def create_session(self, **kwargs: Any) -> _FakeSession:
            raise RuntimeError("boom")

    session = GitHubSession(
        client_factory=lambda token: _FakeClient(token),
        requests_adapter=BrokenAdapter(),
    )
    with pytest.raises(RuntimeError, match="boom"):
        session.initialize_github_session("broken")
    with pytest.raises(GitHubSessionError, match="not initialized"):
        session.session_info("broken")


def test_cleanup_without_requests_library_is_safe():
    session = GitHubSession(
        client_factory=lambda token: _FakeClient(token),
        requests_adapter=None,
    )
    session.cleanup_github_session()


def test_real_client_construction_uses_api_root():
    session = GitHubSession(
        api_url="https://github.example.com/api/v3",
        enterprise_hosts={"github.example.com"},
    )
    client = session._new_client(_fake_pat(), "https://github.example.com/api/v3")
    assert isinstance(client, GitHubClient)
    assert client.api_root == "https://github.example.com/api/v3"
    assert session._validate_api_url(API_ROOT) == API_ROOT


def test_gh_subprocess_paths(monkeypatch):
    session = GitHubSession(requests_adapter=_FakeRequestsAdapter())
    gh_token = _fake_pat("g")

    def completed(returncode: int, stdout: str = ""):
        return subprocess.CompletedProcess(
            args=["gh", "auth", "token"],
            returncode=returncode,
            stdout=stdout,
            stderr="",
        )

    with patch.object(
        session_module.subprocess,
        "run",
        return_value=completed(0, gh_token + "\n"),
    ) as run:
        assert session._token_from_gh() == gh_token
        assert run.call_args.args[0] == ["gh", "auth", "token"]
        assert run.call_args.kwargs["check"] is False

    with patch.object(session_module.subprocess, "run", return_value=completed(1)):
        with pytest.raises(GitHubSessionError, match="exit code 1"):
            session._token_from_gh()

    with patch.object(
        session_module.subprocess,
        "run",
        side_effect=FileNotFoundError,
    ):
        with pytest.raises(GitHubSessionError, match="not installed"):
            session._token_from_gh()

    with patch.object(
        session_module.subprocess,
        "run",
        side_effect=subprocess.TimeoutExpired(cmd="gh", timeout=1),
    ):
        with pytest.raises(GitHubSessionError, match="timed out"):
            session._token_from_gh()


def test_pat_missing_environment_is_clear(monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    session = GitHubSession(
        client_factory=lambda token: _FakeClient(token),
        requests_adapter=_FakeRequestsAdapter(),
    )
    with pytest.raises(GitHubSessionError, match="GITHUB_TOKEN"):
        session.initialize_github_session("missing-env")
    with pytest.raises(GitHubSessionError, match="GITHUB_TOKEN"):
        session.initialize_github_session_auto(auth_method="PAT")


def test_empty_session_name_and_empty_token_are_rejected(monkeypatch):
    with pytest.raises(GitHubSessionError, match="empty token"):
        session_module._normalize_token("", "test")
    monkeypatch.setenv("GITHUB_TOKEN", _fake_pat())
    session = GitHubSession(
        client_factory=lambda token: _FakeClient(token),
        requests_adapter=_FakeRequestsAdapter(),
    )
    with pytest.raises(GitHubSessionError, match="Session name"):
        session.initialize_github_session("   ")


def test_adapter_must_return_configurable_session(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", _fake_pat())

    class EmptyAdapter(_FakeRequestsAdapter):
        def create_session(self, **kwargs: Any) -> None:
            return None

    session = GitHubSession(
        client_factory=lambda token: _FakeClient(token),
        requests_adapter=EmptyAdapter(),
    )
    with pytest.raises(GitHubSessionError, match="did not return"):
        session.initialize_github_session("bad-adapter")


def test_auto_dispatches_to_github_app():
    session = GitHubSession(
        client_factory=lambda token: _FakeClient(token),
        requests_adapter=_FakeRequestsAdapter(),
    )
    with patch.object(
        session,
        "initialize_github_session_with_installation_token",
        return_value="app-session",
    ) as app_init:
        assert (
            session.initialize_github_session_auto(
                "app-session",
                auth_method="GITHUB_APP",
                installation_id="42",
            )
            == "app-session"
        )
    assert app_init.call_args.kwargs["installation_id"] == "42"


def test_installation_token_session_uses_app_environment(monkeypatch):
    monkeypatch.setenv("GITHUB_APP_ID", "12345")
    monkeypatch.setenv("GITHUB_APP_INSTALLATION_ID", "42")
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY", "unused")
    seen: list[str] = []

    def factory(token: str) -> _FakeClient:
        seen.append(token)
        return _FakeClient(token)

    session = GitHubSession(
        client_factory=factory,
        requests_adapter=_FakeRequestsAdapter(),
    )
    with patch.object(
        session_module,
        "get_installation_token",
        return_value=_fake_pat("h"),
    ) as token_getter:
        assert session.initialize_github_session_with_installation_token("app") == "app"
    assert seen == [_fake_pat("h")]
    assert token_getter.call_args.kwargs["app_id"] == "12345"
    assert session.session_info("app")["auth_method"] == "github_app"


def test_graphql_rejects_non_object_and_missing_data():
    client = _FakeClient()
    session = GitHubSession(
        client_factory=lambda token: client,
        requests_adapter=_FakeRequestsAdapter(),
    )
    session._initialize_with_token(
        "graphql-errors",
        _fake_pat(),
        auth_method="test",
        api_url=API_ROOT,
        requests_session=False,
    )
    client.graphql_response = ["not", "an", "object"]  # type: ignore[assignment]
    with pytest.raises(GitHubSessionError, match="non-object"):
        session.execute_graphql_query("query", session_name="graphql-errors")
    client.graphql_response = {"data": None}
    with pytest.raises(GitHubSessionError, match="missing data"):
        session.execute_graphql_query("query", session_name="graphql-errors")


def test_graphql_endpoint_is_safe_and_enterprise_aware():
    public = GitHubClient("token")
    assert public.graphql_url == f"{API_ROOT}/graphql"

    enterprise = GitHubClient(
        "token",
        api_root="https://github.example.com/api/v3",
        allowed_hosts={"github.example.com"},
    )
    assert enterprise.graphql_url == "https://github.example.com/api/graphql"

    with pytest.raises(ValueError, match="host"):
        GitHubClient(
            "token",
            api_root="https://github.example.com/api/v3",
            allowed_hosts={"github.example.com"},
            graphql_url="https://evil.example.net/graphql",
        )


def test_enterprise_environment_configuration_is_explicit(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", _fake_pat())
    monkeypatch.setenv("GITHUB_API_URL", "https://github.example.com/api/v3")
    monkeypatch.setenv("GITHUB_ENTERPRISE_HOSTS", "github.example.com")
    session = GitHubSession(
        client_factory=lambda token: _FakeClient(token),
        requests_adapter=_FakeRequestsAdapter(),
    )
    session.initialize_github_session("enterprise", requests_session=False)
    info = session.session_info("enterprise")
    assert info["api_url"] == "https://github.example.com/api/v3"

    monkeypatch.delenv("GITHUB_ENTERPRISE_HOSTS", raising=False)
    not_allowed = GitHubSession(
        client_factory=lambda token: _FakeClient(token),
        requests_adapter=_FakeRequestsAdapter(),
    )
    with pytest.raises(ValueError, match="host"):
        not_allowed.initialize_github_session(
            "not-allowed",
            api_url="https://github.example.com/api/v3",
            requests_session=False,
        )


def test_api_base_urls_reject_query_strings():
    with pytest.raises(ValueError, match="query"):
        GitHubClient("token", api_root=f"{API_ROOT}?access_token=secret")
    session = GitHubSession(
        client_factory=lambda token: _FakeClient(token),
        requests_adapter=_FakeRequestsAdapter(),
    )
    with pytest.raises(ValueError, match="query"):
        session._validate_api_url(f"{API_ROOT}?access_token=secret")
