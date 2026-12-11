"""Convenience top-level import for gsa_compliance_robot.github.evidence."""

from __future__ import annotations

from gsa_compliance_robot.github.evidence import (
    ALLOWED_REPO_SUBPATHS,
    ReadOnlyGitHubEvidenceCollector,
    validate_readonly_repo_subpath,
)

__all__ = [
    "ALLOWED_REPO_SUBPATHS",
    "ReadOnlyGitHubEvidenceCollector",
    "validate_readonly_repo_subpath",
]
