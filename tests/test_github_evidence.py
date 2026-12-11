from __future__ import annotations

import json
from typing import Any

import pytest
from gsa_compliance_robot.github import GitHubClientError
from gsa_compliance_robot.github_evidence import (
    ReadOnlyGitHubEvidenceCollector,
    validate_readonly_repo_subpath,
)
from gsa_compliance_robot.redaction import RedactionListener


class FakeGitHubClient:
    def __init__(self, responses: dict[str, Any]) -> None:
        self.responses = responses
        self.calls: list[str] = []

    def get(self, url: str) -> Any:
        self.calls.append(url)
        if url in self.responses:
            val = self.responses[url]
            if isinstance(val, Exception):
                raise val
            return val
        raise AssertionError(f"Unexpected URL requested: {url}")


class TestSubpathAllowlist:
    def test_accepts_allowlisted_subpaths_and_safe_queries(self) -> None:
        assert validate_readonly_repo_subpath("") == ""
        assert validate_readonly_repo_subpath("rulesets") == "/rulesets"
        assert validate_readonly_repo_subpath("/rulesets/576017") == "/rulesets/576017"
        assert (
            validate_readonly_repo_subpath("/rules/branches/main")
            == "/rules/branches/main"
        )
        assert validate_readonly_repo_subpath("/environments") == "/environments"
        assert (
            validate_readonly_repo_subpath("/contents/uv.lock?ref=main")
            == "/contents/uv.lock?ref=main"
        )
        assert (
            validate_readonly_repo_subpath("/actions/runs?per_page=10&status=completed")
            == "/actions/runs?per_page=10&status=completed"
        )

    def test_rejects_disallowed_endpoints_traversal_and_unsafe_queries(self) -> None:
        for bad in (
            "/issues",
            "/pulls",
            "/hooks",
            "/collaborators",
            "/contents/../secrets",
            "//rulesets",
            "https://evil.example.com/rulesets",
            "/rulesets#frag",
            "/actions/runs?token=secret",
        ):
            with pytest.raises(ValueError):
                validate_readonly_repo_subpath(bad)
        with pytest.raises(ValueError, match="must be a string"):
            validate_readonly_repo_subpath(None)  # type: ignore[arg-type]


class TestReadOnlyGitHubEvidenceCollector:
    def setup_method(self) -> None:
        RedactionListener._extra_literals.clear()
        RedactionListener._extra_patterns.clear()

    def test_configuration_validation_and_get_only_guard(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("GITHUB_TOKEN", raising=False)
        unconfigured = ReadOnlyGitHubEvidenceCollector()
        assert unconfigured.validate_readonly_subpath("/rulesets") == "/rulesets"
        with pytest.raises(RuntimeError, match="not configured"):
            unconfigured.collect_repository_rulesets()

        with pytest.raises(ValueError, match="token"):
            unconfigured.configure_github_evidence("example-org/example-repo")

        for bad_repo in ("invalid", "a/b/c", "../repo", "org/.."):
            with pytest.raises(ValueError):
                unconfigured.configure_github_evidence(bad_repo, token="tok")  # noqa: S106

        fake = FakeGitHubClient({})
        collector = ReadOnlyGitHubEvidenceCollector(
            "example-org/example-repo", client=fake
        )
        for verb in ("POST", "PUT", "PATCH", "DELETE"):
            with pytest.raises(ValueError, match="GET requests only"):
                collector.request_readonly_endpoint("/rulesets", method=verb)

    def test_collects_redacted_posture_rulesets_environments_paths_and_runs(
        self,
    ) -> None:
        base = "https://api.github.com/repos/example-org/example-repo"
        fake_pat = "ghp_" + "b" * 36
        fake = FakeGitHubClient(
            {
                base: {
                    "full_name": "example-org/example-repo",
                    "visibility": "private",
                    "private": True,
                    "default_branch": "main",
                    "delete_branch_on_merge": True,
                    "security_and_analysis": {
                        "secret_scanning": {"status": "enabled"},
                        "dependabot_security_updates": {"status": "enabled"},
                    },
                },
                f"{base}/rulesets": [{"id": 1001, "name": f"main-{fake_pat}"}],
                f"{base}/rulesets/1001": {
                    "id": 1001,
                    "enforcement": "active",
                    "rules": [{"type": "pull_request"}],
                },
                f"{base}/environments": {
                    "environments": [
                        {
                            "name": "production",
                            "protection_rules": [{"type": "required_reviewers"}],
                            "deployment_branch_policy": {"protected_branches": True},
                        }
                    ]
                },
                f"{base}/contents/uv.lock?ref=main": {
                    "path": "uv.lock",
                    "type": "file",
                    "size": 1234,
                    "sha": "abc123",
                    "content": "SHOULD_BE_STRIPPED_BASE64_BLOB",
                },
                f"{base}/contents/.github/workflows": [
                    {"name": "ci.yml", "type": "file", "sha": "def456"}
                ],
                f"{base}/contents/missing.txt": GitHubClientError(
                    "GET", f"{base}/contents/missing.txt", 404, "Not Found"
                ),
                f"{base}/contents/err.txt": GitHubClientError(
                    "GET", f"{base}/contents/err.txt", 500, "Server Error"
                ),
                f"{base}/actions/runs?per_page=5": {
                    "workflow_runs": [
                        {
                            "id": 99,
                            "name": f"drift-{fake_pat}",
                            "event": "schedule",
                            "status": "completed",
                            "conclusion": "success",
                            "head_branch": "main",
                            "created_at": "2026-12-11T00:00:00Z",
                        }
                    ]
                },
            }
        )
        collector = ReadOnlyGitHubEvidenceCollector(
            "example-org/example-repo", client=fake
        )

        posture = collector.collect_repository_posture()
        assert posture["default_branch"] == "main"
        assert posture["security_and_analysis"]["secret_scanning"] == "enabled"  # noqa: S105

        rulesets = collector.collect_repository_rulesets()
        assert len(rulesets) == 1
        assert "ghp_" not in json.dumps(rulesets)

        detail = collector.collect_ruleset_detail(1001)
        assert detail["enforcement"] == "active"
        with pytest.raises(ValueError, match="numeric"):
            collector.collect_ruleset_detail("abc")

        envs = collector.collect_repository_environments()
        assert envs[0]["name"] == "production"

        file_meta = collector.collect_repo_path_metadata("uv.lock", ref="main")
        assert file_meta == {
            "path": "uv.lock",
            "exists": True,
            "type": "file",
            "size": 1234,
            "sha": "abc123",
        }
        assert "content" not in file_meta

        dir_meta = collector.collect_repo_path_metadata(".github/workflows")
        assert dir_meta["type"] == "dir" and len(dir_meta["entries"]) == 1

        missing_meta = collector.collect_repo_path_metadata("missing.txt")
        assert missing_meta == {
            "path": "missing.txt",
            "exists": False,
            "type": "missing",
        }

        with pytest.raises(GitHubClientError):
            collector.collect_repo_path_metadata("err.txt")
        with pytest.raises(ValueError, match="non-empty"):
            collector.collect_repo_path_metadata(" / ")

        runs = collector.collect_workflow_runs_summary(per_page=5)
        assert len(runs) == 1 and "ghp_" not in runs[0]["name"]
