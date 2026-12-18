"""Inventory and policy-check the JavaScript assets a live page loads.

Policy (per script ``src``):
    * same-origin (or first-party allowlisted host) -> ``self_hosted``; these must
      be vendored in the site repo so Dependabot / lockfile scanning covers them.
    * any other origin -> ``third_party``; must carry BOTH a pinned version in the
      URL (exact ``x.y.z``, not ``latest`` / ``@3`` / ``3.x``) AND a Subresource
      Integrity ``integrity="sha256|sha384|sha512-..."`` attribute. SRI pins the
      exact bytes (the "signing key" for the asset), version pinning keeps the
      hash stable.

Vendor allowlist (optional JSON file, ``{"schema_version": 1, "entries": [...]}``):
fixed-URL services that cannot carry a version or SRI hash (e.g. federal analytics
loaders) may be exempted from the pin/SRI rules. An entry is honored only when it
names ``host`` and ``rationale``, has a non-empty ``approved_by``, and ``expires``
(ISO date, if present) has not passed. Unapproved or expired entries are NOT
honored; the finding stays and carries ``allowlist_status`` (``pending`` /
``expired`` / ``invalid``) so reviewers can see a candidate exists. Plain-HTTP
scripts are never exempt.

Finding types: UNPINNED_CDN_VERSION, MISSING_SRI, WEAK_SRI, MISSING_CROSSORIGIN,
INSECURE_SCRIPT_URL, VENDORED_JS_UNMONITORED, PROBE_ERROR. Findings are dicts
``{feature, type, expected, actual, source}`` like the other compliance checks.

Only stdlib + requests (+ PyYAML for Dependabot YAML parsing); one GET per page,
short timeout, no script execution.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from datetime import UTC, date, datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

import requests
import yaml

__all__ = ["FEATURE", "JavaScriptAssetChecks"]

FEATURE = "Third-Party JavaScript"
_SRI_RE = re.compile(r"^(sha256|sha384|sha512)-[A-Za-z0-9+/]+={0,2}$")
_STRONG_SRI = {"sha384", "sha512"}
_DIGEST_LENGTHS = {"sha256": 32, "sha384": 48, "sha512": 64}
# x.y.z, optionally prefixed by @ / v / - / _ / / and with a prerelease suffix.
_EXACT_VERSION_RE = re.compile(r"(?<![\d.])v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.]+)?(?!\d)")


class _ScriptParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.scripts: list[dict[str, str | None]] = []
        self.base: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v if v is not None else "") for k, v in attrs}
        if tag == "base" and a.get("href") and self.base is None:
            self.base = a["href"]
        elif tag == "script":
            self.scripts.append(a)
        elif (
            tag == "link"
            and (a.get("rel") or "").lower() in {"modulepreload"}
            and a.get("href")
        ):
            self.scripts.append(
                {"src": a["href"], **{k: v for k, v in a.items() if k != "href"}}
            )


_VENDORED_PATH_RE = re.compile(
    r"/(?:vendor|vendors|lib|libs|third[-_]party|node_modules|uswds|dist)/"
    r"|\.min\.js$|[-._@]v?\d+\.\d+(?:\.\d+)?(?:[-._/]|$)",
    re.IGNORECASE,
)
_MONITORING_ECOSYSTEMS = {"npm", "gitsubmodule"}


def _looks_vendored(url: str) -> bool:
    return bool(_VENDORED_PATH_RE.search(urlsplit(url).path))


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def _is_pinned(url: str) -> bool:
    parts = urlsplit(url)
    return bool(_EXACT_VERSION_RE.search(parts.path + "?" + parts.query))


def _host_matches(host: str, patterns: list[str]) -> bool:
    return any(
        host == p or (p.startswith("*.") and host.endswith(p[1:])) for p in patterns
    )


def _finding(
    ftype: str, expected: str, actual: str, source: str, allowlist_status: str = ""
) -> dict[str, Any]:
    finding = {
        "feature": FEATURE,
        "type": ftype,
        "expected": expected,
        "actual": actual,
        "source": source,
    }
    if allowlist_status:
        finding["allowlist_status"] = allowlist_status
    return finding


def _entry_status(entry: dict[str, Any], today: str) -> str:
    if not str(entry.get("approved_by") or "").strip():
        return "pending"
    expires = str(entry.get("expires") or "").strip()
    if expires:
        try:
            if date.fromisoformat(expires).isoformat() != expires:
                return "invalid"
            if date.fromisoformat(expires) < date.fromisoformat(today):
                return "expired"
        except ValueError:
            return "invalid"
    return "approved"


def _valid_sri(token: str) -> bool:
    if not _SRI_RE.fullmatch(token):
        return False
    algorithm, digest = token.split("-", 1)
    try:
        decoded = base64.b64decode(digest, validate=True)
    except (ValueError, binascii.Error):
        return False
    return len(decoded) == _DIGEST_LENGTHS[algorithm]


def _allowlist_status(url: str, allowlist: list[dict[str, Any]], today: str) -> str:
    """Best status ('approved' > 'expired' > 'invalid' > 'pending' > '') across matching entries."""
    host, path = _host(url), urlsplit(url).path
    rank = {"": 0, "pending": 1, "invalid": 2, "expired": 3, "approved": 4}
    best = ""
    for entry in allowlist:
        if not _host_matches(host, [str(entry["host"]).lower()]):
            continue
        if not path.startswith(str(entry.get("path_prefix") or "")):
            continue
        status = _entry_status(entry, today)
        if rank[status] > rank[best]:
            best = status
    return best


class JavaScriptAssetChecks:
    """Robot library: list and police the JavaScript a live site loads."""

    ROBOT_LIBRARY_SCOPE = "GLOBAL"

    def __init__(
        self, timeout: float = 15.0, user_agent: str = "gsa-compliance-js-assets/1"
    ) -> None:
        self._timeout = timeout
        self._headers = {"User-Agent": user_agent, "Accept": "text/html"}

    def classify_script_assets(
        self,
        html: str,
        page_url: str,
        first_party_hosts: str | list[str] = "",
    ) -> list[dict[str, Any]]:
        """Parse ``html`` and return one record per external ``<script src>``.

        ``first_party_hosts``: comma-separated or list of extra hosts treated as
        self-hosted (supports ``*.example.gov``). Same host as ``page_url`` is
        always first-party.
        """
        if isinstance(first_party_hosts, str):
            first_party_hosts = [
                h.strip().lower() for h in first_party_hosts.split(",") if h.strip()
            ]
        parser = _ScriptParser()
        parser.feed(html or "")
        base = urljoin(page_url, parser.base) if parser.base else page_url
        page_host = _host(page_url)
        records = []
        for attrs in parser.scripts:
            src = (attrs.get("src") or "").strip()
            if not src:
                continue
            url = urljoin(base, src)
            host = _host(url)
            first_party = host == page_host or _host_matches(host, first_party_hosts)
            records.append(
                {
                    "url": url,
                    "host": host,
                    "origin": "self_hosted" if first_party else "third_party",
                    "integrity": (attrs.get("integrity") or "").strip(),
                    "crossorigin": attrs.get("crossorigin"),
                    "pinned_version": _is_pinned(url),
                    "type": attrs.get("type") or "",
                }
            )
        return records

    def load_vendor_allowlist(self, path: str = "") -> list[dict[str, Any]]:
        """Load and validate the vendor allowlist; a missing/empty ``path`` means none."""
        if not path or not Path(path).is_file():
            return []
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"{path}: expected an allowlist object")
        entries = data.get("entries")
        if data.get("schema_version") != 1 or not isinstance(entries, list):
            raise ValueError(
                f"{path}: expected schema_version 1 with an 'entries' list"
            )
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError(f"{path}: every entry must be an object")
            if (
                not str(entry.get("host") or "").strip()
                or not str(entry.get("rationale") or "").strip()
            ):
                raise ValueError(f"{path}: every entry needs 'host' and 'rationale'")
        return entries

    def evaluate_script_assets(
        self,
        assets: list[dict[str, Any]],
        page_url: str,
        allowlist: list[dict[str, Any]] | None = None,
        today: str = "",
    ) -> list[dict[str, Any]]:
        """Return policy findings for ``classify_script_assets`` output.

        Sets ``allowlist_status`` on each third-party asset record as a side effect.
        """
        today = today or datetime.now(UTC).date().isoformat()
        findings: list[dict[str, Any]] = []
        for asset in assets:
            url = asset["url"]
            if urlsplit(url).scheme != "https":
                findings.append(
                    _finding(
                        "INSECURE_SCRIPT_URL", "https:// script URL", url, page_url
                    )
                )
            if asset["origin"] != "third_party":
                continue
            status = _allowlist_status(url, allowlist or [], today)
            asset["allowlist_status"] = status
            if status == "approved" and urlsplit(url).scheme == "https":
                continue
            if not asset["pinned_version"]:
                findings.append(
                    _finding(
                        "UNPINNED_CDN_VERSION",
                        "exact version (x.y.z) in CDN URL, or self-host the file",
                        url,
                        page_url,
                        status,
                    )
                )
            tokens = asset["integrity"].split()
            if not tokens:
                findings.append(
                    _finding(
                        "MISSING_SRI",
                        'integrity="sha384-..." (Subresource Integrity)',
                        url,
                        page_url,
                        status,
                    )
                )
                continue
            if not all(_valid_sri(t) for t in tokens):
                findings.append(
                    _finding(
                        "MISSING_SRI",
                        "valid SRI hash token",
                        asset["integrity"],
                        page_url,
                        status,
                    )
                )
            elif not any(t.split("-", 1)[0] in _STRONG_SRI for t in tokens):
                findings.append(
                    _finding(
                        "WEAK_SRI",
                        "sha384 or sha512 integrity hash",
                        asset["integrity"],
                        page_url,
                        status,
                    )
                )
            if asset["crossorigin"] is None:
                findings.append(
                    _finding(
                        "MISSING_CROSSORIGIN",
                        'crossorigin="anonymous" (required for SRI on cross-origin scripts)',
                        url,
                        page_url,
                        status,
                    )
                )
        return findings

    def evaluate_vendored_monitoring(
        self,
        assets: list[dict[str, Any]],
        dependabot_config: str,
        package_manifest_present: bool,
        repo: str = "",
    ) -> list[dict[str, Any]]:
        """Flag self-hosted, vendored-looking scripts that no Dependabot ecosystem watches.

        A vendored script is monitored when ``dependabot.yml`` enables ``npm`` AND the
        repo has a ``package.json`` (so the library is a declared dependency), or
        ``gitsubmodule``. This cannot prove a specific file maps to a specific
        package; it detects the common failure of copied-in files with no manifest.
        """
        vendored = sorted(
            {
                a["url"]
                for a in assets
                if a["origin"] == "self_hosted" and _looks_vendored(a["url"])
            }
        )
        if not vendored:
            return []
        try:
            config = yaml.safe_load(dependabot_config or "") or {}
        except yaml.YAMLError as exc:
            raise ValueError("Invalid Dependabot YAML") from exc
        if not isinstance(config, dict) or not isinstance(
            config.get("updates", []), list
        ):
            raise ValueError("Dependabot config must contain an updates list")
        ecosystems = {
            entry.get("package-ecosystem")
            for entry in config.get("updates", [])
            if isinstance(entry, dict)
            and (entry.get("directory") == "/" or "/" in entry.get("directories", []))
            and entry.get("package-ecosystem") in _MONITORING_ECOSYSTEMS
        }
        monitored = "gitsubmodule" in ecosystems or (
            "npm" in ecosystems and package_manifest_present
        )
        if monitored:
            return []
        detail = "; ".join(vendored[:5]) + (
            f" (+{len(vendored) - 5} more)" if len(vendored) > 5 else ""
        )
        return [
            _finding(
                "VENDORED_JS_UNMONITORED",
                "Dependabot npm (with package.json) or gitsubmodule ecosystem covering vendored scripts",
                f"{len(vendored)} vendored script(s), ecosystems={sorted(ecosystems) or 'none'}, "
                f"package.json={'yes' if package_manifest_present else 'no'}: {detail}",
                repo or vendored[0],
            )
        ]

    def fetch_page_html(self, url: str) -> str:
        """GET ``url`` (https:// assumed) with TLS verification; raise on transport error."""
        if not re.match(r"^https?://", url):
            url = f"https://{url}"
        resp = requests.get(
            url, headers=self._headers, timeout=self._timeout, verify=True
        )
        resp.raise_for_status()
        return resp.text

    def get_live_javascript_assets(
        self,
        site_url: str,
        first_party_hosts: str | list[str] = "",
        allowlist_path: str = "",
    ) -> dict[str, Any]:
        """Fetch ``site_url`` and return ``{url, assets, findings}``.

        ``allowlist_path``: optional vendor allowlist JSON (see module docstring).

        Transport failures are reported as a ``PROBE_ERROR`` finding (not an
        exception) so one unreachable site cannot abort a fleet run.
        """
        url = site_url if re.match(r"^https?://", site_url) else f"https://{site_url}"
        try:
            html = self.fetch_page_html(url)
        except requests.RequestException as exc:
            return {
                "url": url,
                "assets": [],
                "findings": [
                    _finding(
                        "PROBE_ERROR",
                        "page reachable over HTTPS",
                        f"{type(exc).__name__}: {exc}",
                        url,
                    )
                ],
            }
        assets = self.classify_script_assets(html, url, first_party_hosts)
        allowlist = self.load_vendor_allowlist(allowlist_path)
        return {
            "url": url,
            "assets": assets,
            "findings": self.evaluate_script_assets(assets, url, allowlist),
        }

    def get_vendored_asset_list(self, assets: list[dict[str, Any]]) -> list[str]:
        """Sorted unique URLs of self-hosted scripts (the vendored set to be Dependabot-monitored)."""
        return sorted({a["url"] for a in assets if a["origin"] == "self_hosted"})
