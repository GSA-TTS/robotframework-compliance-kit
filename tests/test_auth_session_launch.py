from __future__ import annotations

import json
import os
import stat
import time
from pathlib import Path
from unittest.mock import patch

import pytest
from gsa_compliance_robot import auth_session_launch as asl
from gsa_compliance_robot.redaction import RedactionListener

FAKE_TOKEN = "gho_" + "FakeTokenForTests0123456789abcdef"
FAKE_CF_TOKEN = "bearer " + "cf-fake-access-token-0123456789abcdef"


def _executable(directory: Path, name: str, body: str) -> Path:
    path = directory / name
    path.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


@pytest.fixture
def bindir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "bin"
    directory.mkdir()
    monkeypatch.setenv("PATH", f"{directory}{os.pathsep}{os.environ['PATH']}")
    return directory


def test_gh_token_is_captured_and_fingerprinted(bindir: Path) -> None:
    _executable(bindir, "gh", f'echo "{FAKE_TOKEN}"')
    lib = asl.AuthSessionLaunch()
    with pytest.raises(asl.SessionLaunchError, match="no session has been launched"):
        lib.last_launch_result()
    token = lib.capture_cli_session_token("gh", "gh", "auth", "token")
    assert token == FAKE_TOKEN
    evidence = lib.last_launch_result()
    assert evidence["fingerprint"] == asl.token_fingerprint(FAKE_TOKEN)
    assert evidence["length"] == len(FAKE_TOKEN)
    assert FAKE_TOKEN not in json.dumps(evidence)
    assert FAKE_TOKEN in RedactionListener._extra_literals


def test_cf_oauth_token_strips_bearer_prefix(bindir: Path) -> None:
    _executable(bindir, "cf", f'echo "{FAKE_CF_TOKEN}"')
    token, _ = asl.run_token_command(["cf", "oauth-token"], source="cf")
    assert token == FAKE_CF_TOKEN.split(" ", 1)[1]


def test_cli_error_modes_and_redaction(
    bindir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(asl.SessionLaunchError, match="empty command"):
        asl.run_token_command([], source="empty")

    _executable(bindir, "gh", f'echo "token {FAKE_TOKEN} rejected" >&2; exit 4')
    with pytest.raises(asl.EarlyExitError) as caught:
        asl.run_token_command(["gh", "auth", "token"], source="gh")
    assert "exited with code 4" in str(caught.value)
    assert FAKE_TOKEN not in str(caught.value)

    _executable(bindir, "gh", "exit 0")
    with pytest.raises(asl.TokenCaptureError, match="printed no token"):
        asl.run_token_command(["gh", "auth", "token"], source="gh")

    for bad in ("not logged in to any hosts", "short", "has space in it 12345678"):
        _executable(bindir, "gh", f'echo "{bad}"')
        with pytest.raises(asl.TokenCaptureError, match="not a token"):
            asl.run_token_command(["gh", "auth", "token"], source="gh")

    _executable(bindir, "cf", "sleep 30")
    started = time.monotonic()
    with pytest.raises(asl.LaunchTimeoutError, match="no result after"):
        asl.run_token_command(["cf", "oauth-token"], source="cf", timeout=0.3)
    assert time.monotonic() - started < 5

    empty_bin = bindir / "empty_sub"
    empty_bin.mkdir()
    monkeypatch.setenv("PATH", str(empty_bin))
    with pytest.raises(asl.EarlyExitError, match="not installed"):
        asl.run_token_command(["gh", "auth", "token"], source="gh")


def test_scrub_masks_known_and_default_shapes_and_truncates() -> None:
    text = f"failed for {FAKE_TOKEN} and ghp_{'a' * 30} " + "x" * 400
    cleaned = asl.scrub(text, FAKE_TOKEN)
    assert FAKE_TOKEN not in cleaned and "ghp_" not in cleaned
    assert len(cleaned) <= asl._STDERR_LIMIT + 3


class FakeBrowser:
    def __init__(
        self, login_after: int | None = None, close_after: int | None = None
    ) -> None:
        self.polls = 0
        self.login_after = login_after
        self.close_after = close_after

    def state(self) -> dict:
        self.polls += 1
        if self.close_after is not None and self.polls > self.close_after:
            raise RuntimeError("Target closed")
        cookies = []
        if self.login_after is not None and self.polls > self.login_after:
            cookies = [
                {"name": "session", "value": FAKE_TOKEN, "domain": ".example.test"}
            ]
        return {"cookies": cookies, "origins": []}

    def alive(self) -> bool:
        return self.close_after is None or self.polls <= self.close_after


def test_wait_for_session_and_cookie_storage_matching(tmp_path: Path) -> None:
    browser = FakeBrowser(login_after=2)
    ticks = iter(range(1000))
    token, state, result = asl.wait_for_session(
        browser.state,
        browser.alive,
        source="login",
        cookie_names=["session"],
        domain_suffix="example.test",
        poll_interval=0,
        sleep=lambda _s: None,
        clock=lambda: float(next(ticks)),
        timeout=50,
    )
    assert token == FAKE_TOKEN
    assert result.fingerprint == asl.token_fingerprint(FAKE_TOKEN)
    assert state["cookies"][0]["name"] == "session"

    with pytest.raises(asl.EarlyExitError, match="browser closed"):
        t2 = iter(range(1000))
        b_closed = FakeBrowser(close_after=1)
        asl.wait_for_session(
            b_closed.state,
            b_closed.alive,
            source="login",
            cookie_names=["session"],
            poll_interval=0,
            sleep=lambda _s: None,
            clock=lambda: float(next(t2)),
            timeout=50,
        )

    with pytest.raises(asl.EarlyExitError, match="browser closed"):
        t3 = iter(range(1000))
        asl.wait_for_session(
            lambda: {"cookies": [], "origins": []},
            lambda: False,
            source="login",
            cookie_names=["session"],
            poll_interval=0,
            sleep=lambda _s: None,
            clock=lambda: float(next(t3)),
            timeout=50,
        )

    with pytest.raises(asl.LaunchTimeoutError, match="did not complete"):
        t4 = iter(range(1000))
        b_hang = FakeBrowser()
        asl.wait_for_session(
            b_hang.state,
            b_hang.alive,
            source="login",
            cookie_names=["session"],
            poll_interval=0,
            sleep=lambda _s: None,
            clock=lambda: float(next(t4)),
            timeout=3,
        )

    with pytest.raises(asl.SessionLaunchError, match="no session cookie"):
        asl.wait_for_session(lambda: {}, lambda: True, source="login")

    assert (
        asl.find_session_token(
            {
                "cookies": [
                    {"name": "session", "value": FAKE_TOKEN, "domain": "evil.test"}
                ]
            },
            cookie_names=["session"],
            domain_suffix="example.test",
        )
        is None
    )
    assert (
        asl.find_session_token(
            {
                "origins": [
                    {
                        "origin": "https://x",
                        "localStorage": [{"name": "tok", "value": FAKE_TOKEN}],
                    }
                ]
            },
            local_storage_keys=["tok"],
        )
        == FAKE_TOKEN
    )


def test_wait_for_authenticated_page_waits_for_predicate_or_closed_tab() -> None:
    checks = []

    def authenticated() -> bool:
        checks.append(True)
        return len(checks) == 3

    asl.wait_for_authenticated_page(
        authenticated,
        lambda: True,
        source="interactive-sso",
        poll_interval=0,
        sleep=lambda _seconds: None,
    )
    assert len(checks) == 3

    with pytest.raises(asl.EarlyExitError, match="browser closed"):
        asl.wait_for_authenticated_page(
            lambda: False,
            lambda: False,
            source="interactive-sso",
            poll_interval=0,
            sleep=lambda _seconds: None,
        )


def test_storage_state_permissions_confinement_and_browser_keyword(
    tmp_path: Path,
) -> None:
    auth_root = tmp_path / ".auth"
    saved = asl.save_storage_state(
        {"cookies": []}, auth_root / "s.json", root=auth_root
    )
    assert stat.S_IMODE(saved.stat().st_mode) == 0o600
    assert stat.S_IMODE(saved.parent.stat().st_mode) == 0o700
    with pytest.raises(asl.SessionLaunchError, match="must be saved under"):
        asl.save_storage_state({}, tmp_path / "elsewhere.json", root=auth_root)

    class FakeBuiltIn:
        def run_keyword(self, name: str, *args: str):
            if name == "Save Storage State":
                out = Path(args[0])
                out.write_text(
                    json.dumps(
                        {
                            "cookies": [
                                {
                                    "name": "sess",
                                    "value": FAKE_TOKEN,
                                    "domain": ".ex.gov",
                                }
                            ],
                            "origins": [],
                        }
                    ),
                    encoding="utf-8",
                )
                return str(out)
            if name == "Get Page Ids":
                return ["page-1"]
            raise AssertionError(name)

    lib = asl.AuthSessionLaunch(auth_dir=str(auth_root))
    target_state = auth_root / "browser.json"
    with patch("robot.libraries.BuiltIn.BuiltIn", return_value=FakeBuiltIn()):
        tok = lib.capture_browser_session_token(
            "web-sso",
            cookie_names="sess",
            domain_suffix="ex.gov",
            storage_path=str(target_state),
        )
    assert tok == FAKE_TOKEN
    assert target_state.is_file()
