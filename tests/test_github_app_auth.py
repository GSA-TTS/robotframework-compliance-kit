from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest

from gsa_compliance_robot.github import app_auth as app_auth_module
from gsa_compliance_robot.github.app_auth import (
    generate_github_app_jwt,
    get_installation_token,
)
from gsa_compliance_robot.github.client import API_ROOT
from gsa_compliance_robot.github.token_utils import GitHubSessionError


def _fake_pat(char: str = "a") -> str:
    return "ghp_" + char * 36


def test_invalid_tokens_and_installation_id_are_rejected():
    with pytest.raises(GitHubSessionError, match="invalid"):
        app_auth_module.normalize_token("not a token", "test")
    with pytest.raises(GitHubSessionError, match="installation ID"):
        get_installation_token("")


def test_get_installation_token_uses_api_client_and_registers_token():
    class FakeAppClient:
        def __init__(self) -> None:
            self.api_root = API_ROOT
            self.posts: list[tuple[str, dict[str, Any]]] = []

        def post(self, url: str, payload: dict[str, Any]) -> dict[str, str]:
            self.posts.append((url, payload))
            return {"token": _fake_pat("1")}

    client = FakeAppClient()
    with patch.object(app_auth_module, "generate_github_app_jwt", return_value="jwt"):
        token = get_installation_token("42", client=client)
    assert token == _fake_pat("1")
    assert client.posts == [(f"{API_ROOT}/app/installations/42/access_tokens", {})]


def test_github_app_jwt_uses_optional_dependency(monkeypatch):
    jwt = pytest.importorskip("jwt")
    serialization = pytest.importorskip("cryptography.hazmat.primitives.serialization")
    rsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.rsa")

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    monkeypatch.setenv("GITHUB_APP_ID", "12345")
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY", pem.decode("utf-8"))

    with patch.object(app_auth_module.time, "time", return_value=1_700_000_000):
        token = generate_github_app_jwt()
    claims = jwt.decode(
        token,
        key.public_key(),
        algorithms=["RS256"],
        issuer="12345",
        options={"verify_exp": False},
    )
    assert claims["iss"] == "12345"
    assert claims["iat"] == 1_699_999_940
    assert claims["exp"] == 1_700_000_300


def test_private_key_path_and_invalid_key_errors(tmp_path, monkeypatch):
    pytest.importorskip("jwt")
    serialization = pytest.importorskip("cryptography.hazmat.primitives.serialization")
    rsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.rsa")

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    key_path = tmp_path / "app.pem"
    key_path.write_bytes(pem)
    monkeypatch.setenv("GITHUB_APP_ID", "12345")
    monkeypatch.delenv("GITHUB_APP_PRIVATE_KEY", raising=False)
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY_PATH", str(key_path))
    assert generate_github_app_jwt()

    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY_PATH", str(tmp_path / "missing.pem"))
    monkeypatch.delenv("GITHUB_APP_PRIVATE_KEY", raising=False)
    with pytest.raises(GitHubSessionError, match="file was not found"):
        generate_github_app_jwt()

    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY", "-----BEGIN INVALID-----")
    monkeypatch.delenv("GITHUB_APP_PRIVATE_KEY_PATH", raising=False)
    with pytest.raises(GitHubSessionError, match="could not be loaded"):
        generate_github_app_jwt()


def test_github_app_jwt_requires_app_id_and_key(monkeypatch):
    pytest.importorskip("jwt")
    monkeypatch.delenv("GITHUB_APP_ID", raising=False)
    monkeypatch.delenv("GITHUB_APP_PRIVATE_KEY", raising=False)
    monkeypatch.delenv("GITHUB_APP_PRIVATE_KEY_PATH", raising=False)
    with pytest.raises(GitHubSessionError, match="App ID"):
        generate_github_app_jwt()

    monkeypatch.setenv("GITHUB_APP_ID", "not-a-number")
    with pytest.raises(GitHubSessionError, match="numeric"):
        generate_github_app_jwt()

    monkeypatch.setenv("GITHUB_APP_ID", "12345")
    with pytest.raises(GitHubSessionError, match="private key is required"):
        generate_github_app_jwt()


def test_github_app_jwt_missing_extra_message():
    real_import = __import__

    def blocked_import(name, *args, **kwargs):
        if name == "jwt" or name.startswith("cryptography"):
            raise ImportError("blocked for test")
        return real_import(name, *args, **kwargs)

    with patch("builtins.__import__", side_effect=blocked_import):
        with pytest.raises(GitHubSessionError, match="github-app"):
            generate_github_app_jwt(app_id="1", private_key="key")


def test_github_app_jwt_encode_failure_is_safe(monkeypatch):
    jwt = pytest.importorskip("jwt")
    serialization = pytest.importorskip("cryptography.hazmat.primitives.serialization")
    rsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.rsa")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    monkeypatch.setenv("GITHUB_APP_ID", "12345")
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY", pem.decode("utf-8"))
    with patch.object(jwt, "encode", side_effect=RuntimeError("boom")):
        with pytest.raises(GitHubSessionError, match="generation failed"):
            generate_github_app_jwt()


def test_get_installation_token_constructs_enterprise_client():
    class AppClient:
        api_root = "https://github.example.com/api/v3"

        def post(self, url: str, payload: dict[str, Any]) -> dict[str, str]:
            return {"token": _fake_pat("2")}

    fake = AppClient()
    with (
        patch.object(app_auth_module, "generate_github_app_jwt", return_value="jwt"),
        patch.object(app_auth_module, "GitHubClient", return_value=fake) as client_cls,
    ):
        token = get_installation_token(
            "7",
            api_url="https://github.example.com/api/v3",
            enterprise_hosts={"github.example.com"},
        )
    assert token == _fake_pat("2")
    assert client_cls.call_args.kwargs["api_root"] == (
        "https://github.example.com/api/v3"
    )


@pytest.mark.parametrize("installation_id", ["abc", "../../user", "0", "-1"])
def test_installation_id_must_be_a_positive_integer(installation_id):
    with pytest.raises(GitHubSessionError, match="installation ID"):
        get_installation_token(installation_id)
