"""Read-only GitHub evidence collector layered on GitHubClient.

Enforces a strict GET-only repository endpoint allowlist for compliance posture
observations (repository settings, rulesets, branch rules, environments, file/tree
metadata without raw secret blobs, and workflow run summaries), scrubbing all
returned strings through RedactionListener.
"""

from __future__ import annotations

import os
import re
import urllib.parse
from typing import Any

from gsa_compliance_robot.github.client import API_ROOT, GitHubClient, GitHubClientError
from gsa_compliance_robot.poam_validation import scrub_data

__all__ = [
    "ALLOWED_REPO_SUBPATHS",
    "ReadOnlyGitHubEvidenceCollector",
    "validate_readonly_repo_subpath",
]

_REPO_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_.-]+$")

ALLOWED_REPO_SUBPATHS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^$"),
    re.compile(r"^/rulesets$"),
    re.compile(r"^/rulesets/[0-9]+$"),
    re.compile(r"^/rules/branches/[A-Za-z0-9_./-]+$"),
    re.compile(r"^/environments$"),
    re.compile(r"^/environments/[A-Za-z0-9_.-]+$"),
    re.compile(r"^/contents/[A-Za-z0-9_./-]+$"),
    re.compile(r"^/git/trees/[A-Za-z0-9_.-]+$"),
    re.compile(r"^/actions/workflows$"),
    re.compile(r"^/actions/runs$"),
    re.compile(r"^/dependabot/alerts$"),
    re.compile(r"^/code-scanning/alerts$"),
    re.compile(r"^/secret-scanning/alerts$"),
)

_ALLOWED_QUERY_KEYS: frozenset[str] = frozenset(
    {"per_page", "page", "ref", "recursive", "state", "branch", "status"}
)


def _validate_owner_repo(repo: str) -> tuple[str, str]:
    if not isinstance(repo, str) or repo.count("/") != 1:
        raise ValueError(f"Repository must be in owner/repo format: {repo!r}")
    owner, name = repo.split("/", 1)
    if (
        not _REPO_SEGMENT_RE.match(owner)
        or not _REPO_SEGMENT_RE.match(name)
        or owner in {".", ".."}
        or name in {".", ".."}
    ):
        raise ValueError(f"Invalid GitHub repository identifier: {repo!r}")
    return owner, name


def validate_readonly_repo_subpath(subpath: str) -> str:
    """Validate a repository-relative subpath (with optional safe query params)."""
    if not isinstance(subpath, str):
        raise ValueError("Endpoint subpath must be a string")
    cleaned = subpath.strip()
    if cleaned and not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme or parsed.netloc or parsed.fragment:
        raise ValueError(f"Subpath must be repository-relative, got {subpath!r}")
    norm_path = parsed.path
    if ".." in norm_path.split("/") or "//" in norm_path:
        raise ValueError(f"Path traversal is not permitted in subpath: {subpath!r}")
    if not any(pattern.match(norm_path) for pattern in ALLOWED_REPO_SUBPATHS):
        raise ValueError(
            f"Endpoint subpath is not in the read-only evidence allowlist: {norm_path!r}"
        )
    if parsed.query:
        params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        disallowed = sorted(set(params) - _ALLOWED_QUERY_KEYS)
        if disallowed:
            raise ValueError(
                f"Query parameter(s) not permitted on read-only evidence request: {disallowed}"
            )
    return cleaned


class ReadOnlyGitHubEvidenceCollector:
    """GET-only, endpoint-allowlisted GitHub evidence collector over GitHubClient."""

    ROBOT_LIBRARY_SCOPE = "GLOBAL"

    def __init__(
        self,
        repo: str = "",
        token: str = "",
        *,
        user_agent: str = "gsa-compliance-robot-evidence",
        client: GitHubClient | None = None,
    ) -> None:
        self._user_agent = user_agent
        self._owner = ""
        self._name = ""
        self._base_url = ""
        self._client: GitHubClient | None = client
        if repo:
            self.configure_github_evidence(repo=repo, token=token, client=client)

    def configure_github_evidence(
        self,
        repo: str,
        token: str = "",
        *,
        client: GitHubClient | None = None,
    ) -> str:
        """Configure target owner/repo and underlying GitHubClient."""
        owner, name = _validate_owner_repo(repo)
        resolved_token = token or os.environ.get("GITHUB_TOKEN", "")
        if client is None and not resolved_token:
            raise ValueError(
                "A GitHub token (argument or GITHUB_TOKEN env var) is required"
            )
        self._owner = owner
        self._name = name
        self._base_url = f"{API_ROOT}/repos/{owner}/{name}"
        self._client = client or GitHubClient(
            token=resolved_token, user_agent=self._user_agent
        )
        return f"{owner}/{name}"

    def _require_configured(self) -> tuple[GitHubClient, str]:
        if self._client is None or not self._base_url:
            raise RuntimeError(
                "ReadOnlyGitHubEvidenceCollector is not configured; call Configure Github Evidence first"
            )
        return self._client, self._base_url

    def validate_readonly_subpath(self, subpath: str) -> str:
        """Robot keyword wrapper around validate_readonly_repo_subpath."""
        return validate_readonly_repo_subpath(subpath)

    def request_readonly_endpoint(
        self, subpath: str = "", *, method: str = "GET"
    ) -> Any:
        """Execute a validated GET-only request against an allowlisted repo subpath."""
        if str(method).upper() != "GET":
            raise ValueError(
                f"ReadOnlyGitHubEvidenceCollector permits GET requests only, got {method!r}"
            )
        client, base_url = self._require_configured()
        validated_subpath = validate_readonly_repo_subpath(subpath)
        payload = client.get(f"{base_url}{validated_subpath}")
        return scrub_data(payload)

    def collect_repository_posture(self) -> dict[str, Any]:
        """Return redacted repository visibility, default branch, and security feature posture."""
        data = self.request_readonly_endpoint("") or {}
        sec = data.get("security_and_analysis") or {}
        features = {
            str(k): str((v or {}).get("status", "unknown"))
            for k, v in sec.items()
            if isinstance(v, dict)
        }
        return scrub_data(
            {
                "full_name": data.get("full_name", f"{self._owner}/{self._name}"),
                "visibility": data.get("visibility", "unknown"),
                "private": bool(data.get("private", False)),
                "default_branch": data.get("default_branch", ""),
                "allow_force_pushes": bool(data.get("allow_force_pushes", False)),
                "delete_branch_on_merge": bool(
                    data.get("delete_branch_on_merge", False)
                ),
                "security_and_analysis": features,
            }
        )

    def collect_repository_rulesets(self) -> list[dict[str, Any]]:
        """Return redacted list of repository ruleset summaries."""
        raw = self.request_readonly_endpoint("/rulesets")
        return list(raw) if isinstance(raw, list) else []

    def collect_ruleset_detail(self, ruleset_id: int | str) -> dict[str, Any]:
        """Return redacted ruleset configuration for ruleset_id."""
        rid = str(ruleset_id).strip()
        if not rid.isdigit():
            raise ValueError(f"ruleset_id must be numeric, got {ruleset_id!r}")
        raw = self.request_readonly_endpoint(f"/rulesets/{rid}")
        return dict(raw) if isinstance(raw, dict) else {}

    def collect_repository_environments(self) -> list[dict[str, Any]]:
        """Return redacted deployment environment metadata entries."""
        raw = self.request_readonly_endpoint("/environments") or {}
        envs = raw.get("environments", []) if isinstance(raw, dict) else []
        return [
            scrub_data(
                {
                    "name": e.get("name", ""),
                    "protection_rules": e.get("protection_rules", []),
                    "deployment_branch_policy": e.get("deployment_branch_policy"),
                }
            )
            for e in envs
            if isinstance(e, dict)
        ]

    def collect_repo_path_metadata(
        self, repo_path: str, ref: str = ""
    ) -> dict[str, Any]:
        """Check file/directory metadata via /contents/ while stripping raw file contents."""
        clean = repo_path.strip().lstrip("/")
        if not clean:
            raise ValueError("repo_path must be non-empty")
        subpath = f"/contents/{clean}"
        if ref.strip():
            subpath = f"{subpath}?ref={urllib.parse.quote(ref.strip(), safe='')}"
        try:
            raw = self.request_readonly_endpoint(subpath)
        except GitHubClientError as exc:
            if exc.status == 404:
                return {"path": clean, "exists": False, "type": "missing"}
            raise
        if isinstance(raw, list):
            return scrub_data(
                {
                    "path": clean,
                    "exists": True,
                    "type": "dir",
                    "entries": [
                        {
                            "name": i.get("name"),
                            "type": i.get("type"),
                            "sha": i.get("sha"),
                        }
                        for i in raw
                        if isinstance(i, dict)
                    ],
                }
            )
        if isinstance(raw, dict):
            return scrub_data(
                {
                    "path": raw.get("path", clean),
                    "exists": True,
                    "type": raw.get("type", "file"),
                    "size": raw.get("size", 0),
                    "sha": raw.get("sha", ""),
                }
            )
        return {"path": clean, "exists": False, "type": "unknown"}

    def collect_workflow_runs_summary(self, per_page: int = 20) -> list[dict[str, Any]]:
        """Return redacted recent GitHub Actions workflow run summaries."""
        limit = max(1, min(int(per_page), 100))
        raw = self.request_readonly_endpoint(f"/actions/runs?per_page={limit}") or {}
        runs = raw.get("workflow_runs", []) if isinstance(raw, dict) else []
        return [
            scrub_data(
                {
                    "id": r.get("id"),
                    "name": r.get("name"),
                    "event": r.get("event"),
                    "status": r.get("status"),
                    "conclusion": r.get("conclusion"),
                    "head_branch": r.get("head_branch"),
                    "created_at": r.get("created_at"),
                }
            )
            for r in runs
            if isinstance(r, dict)
        ]
