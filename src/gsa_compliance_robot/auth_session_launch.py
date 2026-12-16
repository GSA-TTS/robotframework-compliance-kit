"""Launch and verify authenticated GitHub and cloud.gov sessions, and capture the token.

Two launch shapes are covered:

* CLI token commands (gh auth token, cf oauth-token): the command must exit 0
  and print a well-formed token within the timeout. A non-zero exit, a silent exit, or a
  hang is reported as a distinct error so a launcher that quits too early cannot be mistaken
  for a working session.
* Interactive browser logins: the browser must stay open until a session cookie (or
  localStorage entry) appears. Closing it first is an early-exit error; running out of time
  is a timeout error.

The token is returned to the caller and registered with the redaction listener. It is never
written to disk, never included in an error message, and the recorded result carries only
a short SHA-256 fingerprint. Browser storage state, which holds cookies, may be saved only
under the confined auth directory (default tests/.auth) with owner-only permissions.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from gsa_compliance_robot import redaction as _redaction

__all__ = [
    "DEFAULT_AUTH_REL_DIR",
    "DEFAULT_TIMEOUT",
    "MIN_TOKEN_LENGTH",
    "AuthSessionLaunch",
    "EarlyExitError",
    "LaunchResult",
    "LaunchTimeoutError",
    "SessionLaunchError",
    "TokenCaptureError",
    "find_session_token",
    "normalize_token",
    "run_token_command",
    "save_storage_state",
    "scrub",
    "token_fingerprint",
    "wait_for_session",
    "wait_for_authenticated_page",
]

DEFAULT_AUTH_REL_DIR = Path("tests") / ".auth"
DEFAULT_TIMEOUT = 30.0
MIN_TOKEN_LENGTH = 8
_TOKEN_RE = re.compile(rf"^[A-Za-z0-9_.~+/=-]{{{MIN_TOKEN_LENGTH},}}$")
_BEARER_RE = re.compile(r"^bearer\s+", re.IGNORECASE)
_STDERR_LIMIT = 200
_LONG_TOKEN_RE = re.compile(r"[A-Za-z0-9_.~+/=-]{20,}")


class SessionLaunchError(RuntimeError):
    """Base class for launch failures. Messages never contain a token."""


class EarlyExitError(SessionLaunchError):
    """The launcher exited, or the browser closed, before a session existed."""


class LaunchTimeoutError(SessionLaunchError):
    """The launcher did not produce a session within the allowed time."""


class TokenCaptureError(SessionLaunchError):
    """The launcher finished but no usable token was produced."""


@dataclass(frozen=True)
class LaunchResult:
    """Evidence of a launch. Holds a fingerprint, never the token itself."""

    source: str
    elapsed_seconds: float
    fingerprint: str
    length: int


def token_fingerprint(token: str) -> str:
    """Short, non-reversible identifier for evidence and log correlation."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:12]


def scrub(text: str, *known: str) -> str:
    """Mask known tokens and default secret shapes, then truncate for error messages."""
    for value in known:
        if value:
            text = text.replace(value, _redaction._MASK)
    for pattern in _redaction._DEFAULT_PATTERNS:
        text = pattern.sub(_redaction._MASK, text)
    text = _LONG_TOKEN_RE.sub(_redaction._MASK, text)
    text = " ".join(text.split())
    return text if len(text) <= _STDERR_LIMIT else text[:_STDERR_LIMIT] + "..."


def normalize_token(raw: str, source: str) -> str:
    """Strip whitespace and a bearer prefix, then check the token is well formed."""
    token = _BEARER_RE.sub("", raw.strip())
    if not token:
        raise TokenCaptureError(f"{source}: command exited 0 but printed no token")
    if not _TOKEN_RE.match(token):
        raise TokenCaptureError(
            f"{source}: output is not a token (expected at least {MIN_TOKEN_LENGTH} "
            "characters from [A-Za-z0-9_.~+/=-] with no whitespace)"
        )
    return token


def run_token_command(
    argv: Sequence[str],
    *,
    source: str,
    timeout: float = DEFAULT_TIMEOUT,
    env: Mapping[str, str] | None = None,
) -> tuple[str, LaunchResult]:
    """Run a token-printing CLI without a shell and return (token, result)."""
    command = [str(part) for part in argv]
    if not command:
        raise SessionLaunchError(f"{source}: empty command")
    executable = shutil.which(command[0], path=(env or os.environ).get("PATH"))
    if executable is None:
        raise EarlyExitError(
            f"{source}: {command[0]!r} is not installed or not on PATH"
        )
    started = time.monotonic()
    try:
        completed = subprocess.run(  # noqa: S603 - shell=False with resolved executable
            [executable, *command[1:]],
            capture_output=True,
            text=True,
            timeout=timeout,
            env={**os.environ, **(env or {})},
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise LaunchTimeoutError(
            f"{source}: no result after {timeout:g}s; the launcher was stopped"
        ) from exc
    elapsed = time.monotonic() - started
    if completed.returncode != 0:
        raise EarlyExitError(
            f"{source}: exited with code {completed.returncode} after {elapsed:.1f}s "
            f"before printing a token: {scrub(completed.stderr)}"
        )
    token = normalize_token(completed.stdout, source)
    _redaction.register_secret(token)
    return token, LaunchResult(source, elapsed, token_fingerprint(token), len(token))


def find_session_token(
    state: Mapping[str, Any],
    *,
    cookie_names: Iterable[str] = (),
    domain_suffix: str = "",
    local_storage_keys: Iterable[str] = (),
) -> str | None:
    """Return the first matching cookie or localStorage value from a storage state."""
    names, keys = set(cookie_names), set(local_storage_keys)
    suffix = domain_suffix.lstrip(".").lower()
    for cookie in state.get("cookies", []) or []:
        domain = str(cookie.get("domain", "")).lstrip(".").lower()
        if cookie.get("name") in names and cookie.get("value"):
            if not suffix or domain == suffix or domain.endswith("." + suffix):
                return str(cookie["value"])
    for origin in state.get("origins", []) or []:
        for item in origin.get("localStorage", []) or []:
            if item.get("name") in keys and item.get("value"):
                return str(item["value"])
    return None


def wait_for_session(
    get_state: Callable[[], Mapping[str, Any]],
    is_alive: Callable[[], bool],
    *,
    source: str,
    cookie_names: Iterable[str] = (),
    domain_suffix: str = "",
    local_storage_keys: Iterable[str] = (),
    timeout: float = 300.0,
    poll_interval: float = 0.5,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> tuple[str, Mapping[str, Any], LaunchResult]:
    """Poll a live browser until it holds a session; fail if it closes or time runs out."""
    names, keys = tuple(cookie_names), tuple(local_storage_keys)
    if not names and not keys:
        raise SessionLaunchError(
            f"{source}: no session cookie or storage key to wait for"
        )
    started = clock()
    while True:
        try:
            state = get_state()
        except Exception as exc:
            raise EarlyExitError(
                f"{source}: browser closed after {clock() - started:.1f}s before login "
                f"completed ({type(exc).__name__})"
            ) from exc
        value = find_session_token(
            state,
            cookie_names=names,
            domain_suffix=domain_suffix,
            local_storage_keys=keys,
        )
        if value:
            token = normalize_token(value, source)
            _redaction.register_secret(token)
            elapsed = clock() - started
            return (
                token,
                state,
                LaunchResult(source, elapsed, token_fingerprint(token), len(token)),
            )
        if not is_alive():
            raise EarlyExitError(
                f"{source}: browser closed after {clock() - started:.1f}s before login "
                "completed"
            )
        if clock() - started >= timeout:
            raise LaunchTimeoutError(
                f"{source}: login did not complete within {timeout:g}s"
            )
        sleep(poll_interval)


def wait_for_authenticated_page(
    is_authenticated: Callable[[], bool],
    is_alive: Callable[[], bool],
    *,
    source: str,
    poll_interval: float = 0.5,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Block until a caller-defined authenticated-page predicate succeeds or closes.

    This intentionally has no elapsed-time success path: callers own the page
    predicate and may stop only after authentication is established or the
    initial browser tab closes.
    """
    while is_alive():
        try:
            if is_authenticated():
                return
        except Exception as exc:
            raise EarlyExitError(
                f"{source}: browser became unavailable before authentication completed "
                f"({type(exc).__name__})"
            ) from exc
        sleep(poll_interval)
    raise EarlyExitError(f"{source}: browser closed before authentication completed")


def save_storage_state(
    state: Mapping[str, Any],
    path: str | os.PathLike[str],
    *,
    root: Path | None = None,
) -> Path:
    """Write storage state with owner-only permissions, only under the confined auth dir."""
    allowed = (root or (Path.cwd() / DEFAULT_AUTH_REL_DIR)).resolve()
    target = Path(path).expanduser().resolve()
    if allowed not in target.parents:
        raise SessionLaunchError(f"storage state must be saved under {allowed}")
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(state, handle)
    os.chmod(target, 0o600)
    return target


def _split_csv(value: str | Iterable[str]) -> tuple[str, ...]:
    if isinstance(value, str):
        return tuple(part.strip() for part in value.split(",") if part.strip())
    return tuple(value)


class AuthSessionLaunch:
    """Robot Framework keywords for launching and capturing authenticated sessions."""

    ROBOT_LIBRARY_SCOPE = "GLOBAL"

    def __init__(self, auth_dir: str = "") -> None:
        self._auth_dir: Path | None = Path(auth_dir) if auth_dir else None
        self._last: LaunchResult | None = None

    def capture_cli_session_token(
        self, source: str, *command: str, timeout: float = DEFAULT_TIMEOUT
    ) -> str:
        """Run a token CLI (for example gh auth token) and return its token."""
        token, self._last = run_token_command(
            command, source=source, timeout=float(timeout)
        )
        return token

    def capture_browser_session_token(
        self,
        source: str,
        cookie_names: str = "",
        domain_suffix: str = "",
        local_storage_keys: str = "",
        timeout: float = 300.0,
        storage_path: str = "",
    ) -> str:
        """Wait in the current Robot Browser context for a session, then return its token."""
        from robot.libraries.BuiltIn import BuiltIn

        builtin = BuiltIn()
        scratch = Path(tempfile.mkdtemp(prefix="rf-auth-"))
        os.chmod(scratch, 0o700)

        def get_state() -> Mapping[str, Any]:
            written = Path(
                builtin.run_keyword("Save Storage State", str(scratch / "state.json"))
            )
            try:
                return json.loads(written.read_text(encoding="utf-8"))
            finally:
                written.unlink(missing_ok=True)

        def is_alive() -> bool:
            try:
                ids = builtin.run_keyword("Get Page Ids", "ACTIVE", "ACTIVE", "ACTIVE")
                return bool(ids)
            except Exception:
                return False

        try:
            token, state, self._last = wait_for_session(
                get_state,
                is_alive,
                source=source,
                cookie_names=_split_csv(cookie_names),
                domain_suffix=domain_suffix,
                local_storage_keys=_split_csv(local_storage_keys),
                timeout=float(timeout),
            )
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
        if storage_path:
            save_storage_state(state, storage_path, root=self._auth_dir)
        return token

    def last_launch_result(self) -> dict[str, Any]:
        """Return the last launch evidence (fingerprint and timing, never the token)."""
        if self._last is None:
            raise SessionLaunchError("no session has been launched yet")
        return asdict(self._last)
