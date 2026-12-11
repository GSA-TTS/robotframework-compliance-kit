"""Read-only POA&M validation harness: observation recorder, tag contract, and preflight.

Provides:
- Run-confined, redacted JSON observation recording reusing RedactionListener.
- poam-open known-gap evaluation semantics (not_met_known_gap -> Robot SKIP,
  regression failure when untagged, and stale-tag detection when a known gap passes).
- Pytest-callable Robot Framework suite tag-contract validation enforcing
  control:<ID>, poam:<id>, and tier:<a|b|c> tags on every test case.
- Read-only preflight validation (directory confinement and boolean env-var presence).
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from robot.api import SkipExecution, TestSuite

from gsa_compliance_robot.redaction import RedactionListener

__all__ = [
    "VALID_TIERS",
    "PoamObservationRecorder",
    "TagContractError",
    "TagContractViolation",
    "assert_compliance_tag_contract",
    "parse_compliance_tags",
    "resolve_poam_outcome",
    "run_poam_preflight",
    "scrub_data",
    "validate_robot_suite_tags",
]

VALID_TIERS: frozenset[str] = frozenset({"a", "b", "c"})
_CONTROL_TAG_RE = re.compile(r"^control:([A-Z]{2}-\d+(?:\(\d+\))?)$")
_POAM_TAG_RE = re.compile(r"^poam:([A-Za-z0-9_.-]+)$")
_TIER_TAG_RE = re.compile(r"^tier:([abc])$")
_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*\.json$")


class TagContractError(AssertionError):
    """Raised when one or more Robot test cases violate the compliance tag contract."""


@dataclass(frozen=True)
class TagContractViolation:
    """Single tag-contract violation on a Robot test case."""

    suite_source: str
    test_name: str
    reason: str

    def format(self) -> str:
        return f"{self.suite_source} :: {self.test_name}: {self.reason}"


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def scrub_data(value: Any) -> Any:
    """Recursively scrub strings in dictionaries, lists, and scalars via RedactionListener."""
    if isinstance(value, str):
        return RedactionListener._scrub(value)
    if isinstance(value, dict):
        return {scrub_data(str(k)): scrub_data(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub_data(item) for item in value]
    return value


def _confine_output_dir(output_dir: str | Path) -> Path:
    if not output_dir or not str(output_dir).strip():
        raise ValueError("output_dir must be a non-empty directory path")
    raw_path = Path(output_dir)
    if ".git" in raw_path.parts:
        raise ValueError(f"Refusing to write observations inside .git: {output_dir}")
    resolved = raw_path.resolve()
    if ".git" in resolved.parts:
        raise ValueError(f"Refusing to write observations inside .git: {resolved}")
    resolved.mkdir(parents=True, exist_ok=True)
    return resolved


def _confine_json_file(base_dir: Path, filename: str) -> Path:
    if (
        not isinstance(filename, str)
        or not _SAFE_FILENAME_RE.match(filename)
        or ".." in filename
    ):
        raise ValueError(
            f"Observation filename must be a simple .json basename, got {filename!r}"
        )
    candidate = base_dir / filename
    if candidate.is_symlink():
        raise ValueError(f"Refusing to write through symlink: {candidate}")
    resolved_base = base_dir.resolve()
    resolved_target = candidate.resolve()
    if resolved_target.parent != resolved_base or resolved_target.name != filename:
        raise ValueError(f"Observation path escapes run directory: {filename!r}")
    return resolved_target


def parse_compliance_tags(tags: list[str] | tuple[str, ...]) -> dict[str, Any]:
    """Parse structured compliance tags from a test case tag sequence."""
    controls: list[str] = []
    poams: list[str] = []
    tiers: list[str] = []
    poam_open = False
    for raw in tags:
        tag = str(raw).strip()
        if tag == "poam-open":
            poam_open = True
            continue
        m_ctrl = _CONTROL_TAG_RE.match(tag)
        if m_ctrl:
            controls.append(m_ctrl.group(1))
            continue
        m_poam = _POAM_TAG_RE.match(tag)
        if m_poam:
            poams.append(m_poam.group(1))
            continue
        m_tier = _TIER_TAG_RE.match(tag)
        if m_tier:
            tiers.append(m_tier.group(1))
    return {
        "controls": controls,
        "poams": poams,
        "tiers": tiers,
        "poam_open": poam_open,
    }


def _iter_suites(suite: TestSuite) -> list[TestSuite]:
    out: list[TestSuite] = []
    if suite.tests:
        out.append(suite)
    for child in suite.suites:
        out.extend(_iter_suites(child))
    return out


def validate_robot_suite_tags(target: str | Path) -> list[TagContractViolation]:
    """Validate that every Robot test under target satisfies the POA&M tag contract."""
    path = Path(target)
    if not path.exists():
        raise FileNotFoundError(f"Robot suite path does not exist: {path}")
    root_suite = TestSuite.from_file_system(path, allow_empty_suite=True)
    violations: list[TagContractViolation] = []
    leaf_suites = _iter_suites(root_suite)
    if not leaf_suites:
        violations.append(
            TagContractViolation(str(path), "<suite>", "no test cases discovered")
        )
        return violations
    for suite in leaf_suites:
        src = str(suite.source or path)
        for test in suite.tests:
            parsed = parse_compliance_tags(list(test.tags))
            if not parsed["controls"]:
                violations.append(
                    TagContractViolation(
                        src, test.name, "missing required control:<ID> tag"
                    )
                )
            if not parsed["poams"]:
                violations.append(
                    TagContractViolation(
                        src, test.name, "missing required poam:<id> tag"
                    )
                )
            if len(parsed["tiers"]) != 1:
                violations.append(
                    TagContractViolation(
                        src,
                        test.name,
                        f"expected exactly one tier:<a|b|c> tag, found {parsed['tiers']}",
                    )
                )
    return violations


def assert_compliance_tag_contract(*targets: str | Path) -> None:
    """Raise TagContractError if any Robot test under targets violates tag rules."""
    if not targets:
        raise ValueError("At least one Robot suite file or directory is required")
    all_violations: list[TagContractViolation] = []
    for target in targets:
        all_violations.extend(validate_robot_suite_tags(target))
    if all_violations:
        formatted = "\n".join(v.format() for v in all_violations)
        raise TagContractError(f"Compliance tag contract violations:\n{formatted}")


def resolve_poam_outcome(*, passed: bool, poam_open: bool) -> dict[str, Any]:
    """Map (passed, poam_open) to observation status and Robot execution action."""
    if passed and not poam_open:
        return {"status": "met", "action": "PASS", "stale_poam_open": False}
    if passed and poam_open:
        return {
            "status": "met_poam_open_stale",
            "action": "PASS",
            "stale_poam_open": True,
        }
    if not passed and poam_open:
        return {
            "status": "not_met_known_gap",
            "action": "SKIP",
            "stale_poam_open": False,
        }
    return {
        "status": "regression_failed",
        "action": "FAIL",
        "stale_poam_open": False,
    }


def run_poam_preflight(
    output_dir: str | Path,
    *,
    tier: str = "a",
    required_env_vars: list[str] | None = None,
) -> dict[str, Any]:
    """Validate run directory confinement, tier label, and boolean env presence."""
    clean_tier = str(tier).strip().lower()
    if clean_tier not in VALID_TIERS:
        raise ValueError(f"Invalid compliance tier {tier!r}; expected one of a, b, c")
    confined = _confine_output_dir(output_dir)
    env_keys = list(required_env_vars or [])
    env_presence = {str(k): bool(os.environ.get(str(k))) for k in env_keys}
    missing = sorted(k for k, present in env_presence.items() if not present)
    return {
        "ok": len(missing) == 0,
        "tier": clean_tier,
        "output_dir": str(confined),
        "env_presence": env_presence,
        "missing_env_vars": missing,
        "checked_at": _utc_now_iso(),
    }


class PoamObservationRecorder:
    """Robot Framework library and Python helper recording redacted POA&M observations."""

    ROBOT_LIBRARY_SCOPE = "GLOBAL"

    def __init__(self, output_dir: str = "") -> None:
        self._output_dir: Path | None = (
            _confine_output_dir(output_dir) if output_dir else None
        )
        self._run_id: str = ""
        self._tier: str = "a"
        self._observations: list[dict[str, Any]] = []

    def start_poam_observation_run(
        self,
        output_dir: str,
        run_id: str = "",
        tier: str = "a",
    ) -> str:
        """Initialize a run-confined POA&M observation session and return run_id."""
        clean_tier = str(tier).strip().lower()
        if clean_tier not in VALID_TIERS:
            raise ValueError(
                f"Invalid compliance tier {tier!r}; expected one of a, b, c"
            )
        self._output_dir = _confine_output_dir(output_dir)
        self._tier = clean_tier
        self._run_id = (
            scrub_data(run_id.strip()) if run_id.strip() else f"poam-{_utc_now_iso()}"
        )
        self._observations = []
        return self._run_id

    def record_poam_observation(
        self,
        check_id: str,
        control_id: str,
        poam_id: str,
        passed: bool,
        poam_open: bool = False,
        summary: str = "",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record a redacted POA&M observation without raising Skip/Fail exceptions."""
        if self._output_dir is None:
            raise RuntimeError(
                "Start Poam Observation Run must be called before recording observations"
            )
        outcome = resolve_poam_outcome(passed=bool(passed), poam_open=bool(poam_open))
        entry: dict[str, Any] = {
            "check_id": scrub_data(str(check_id)),
            "control_id": scrub_data(str(control_id)),
            "poam_id": scrub_data(str(poam_id)),
            "tier": self._tier,
            "passed": bool(passed),
            "poam_open": bool(poam_open),
            "status": outcome["status"],
            "action": outcome["action"],
            "stale_poam_open": outcome["stale_poam_open"],
            "summary": scrub_data(str(summary)),
            "details": scrub_data(details or {}),
            "recorded_at": _utc_now_iso(),
        }
        self._observations.append(entry)
        return entry

    def evaluate_poam_check(
        self,
        check_id: str,
        control_id: str,
        poam_id: str,
        passed: bool,
        poam_open: bool = False,
        summary: str = "",
        details: dict[str, Any] | None = None,
        fail_on_stale_open: bool = False,
    ) -> dict[str, Any]:
        """Record a POA&M check and enforce poam-open SKIP/FAIL semantics in Robot."""
        entry = self.record_poam_observation(
            check_id=check_id,
            control_id=control_id,
            poam_id=poam_id,
            passed=passed,
            poam_open=poam_open,
            summary=summary,
            details=details,
        )
        status = entry["status"]
        if status == "not_met_known_gap":
            raise SkipExecution(
                f"[{entry['control_id']} / poam:{entry['poam_id']}] Known open gap (not_met_known_gap): {entry['summary']}"
            )
        if status == "regression_failed":
            raise AssertionError(
                f"[{entry['control_id']} / poam:{entry['poam_id']}] Compliance check failed: {entry['summary']}"
            )
        if status == "met_poam_open_stale" and fail_on_stale_open:
            raise AssertionError(
                f"[{entry['control_id']} / poam:{entry['poam_id']}] Check passed while tagged poam-open; review and remove stale tag"
            )
        return entry

    def write_poam_observations(self, filename: str = "observations.json") -> str:
        """Write recorded observations to a confined JSON file inside output_dir."""
        if self._output_dir is None:
            raise RuntimeError(
                "Start Poam Observation Run must be called before writing observations"
            )
        target = _confine_json_file(self._output_dir, filename)
        counts = {
            "met": 0,
            "met_poam_open_stale": 0,
            "not_met_known_gap": 0,
            "regression_failed": 0,
        }
        for item in self._observations:
            counts[item["status"]] = counts.get(item["status"], 0) + 1
        payload = {
            "schema_version": 1,
            "run_id": self._run_id,
            "tier": self._tier,
            "written_at": _utc_now_iso(),
            "counts": counts,
            "total": len(self._observations),
            "observations": list(self._observations),
        }
        target.write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        return str(target)

    def run_poam_preflight_check(
        self,
        output_dir: str,
        tier: str = "a",
        required_env_vars: list[str] | None = None,
    ) -> dict[str, Any]:
        """Robot keyword wrapper around run_poam_preflight."""
        result = run_poam_preflight(
            output_dir, tier=tier, required_env_vars=required_env_vars
        )
        if not result["ok"]:
            missing = ", ".join(result["missing_env_vars"])
            raise RuntimeError(f"POA&M preflight failed; missing env vars: {missing}")
        return result
