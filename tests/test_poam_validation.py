from __future__ import annotations

import json
from pathlib import Path

import pytest
from gsa_compliance_robot.poam_validation import (
    PoamObservationRecorder,
    TagContractError,
    assert_compliance_tag_contract,
    parse_compliance_tags,
    resolve_poam_outcome,
    run_poam_preflight,
    scrub_data,
    validate_robot_suite_tags,
)
from gsa_compliance_robot.redaction import RedactionListener
from robot.api import SkipExecution


class TestOutcomeAndRedaction:
    def setup_method(self) -> None:
        RedactionListener._extra_literals.clear()
        RedactionListener._extra_patterns.clear()

    def test_resolve_poam_outcome_truth_table(self) -> None:
        assert resolve_poam_outcome(passed=True, poam_open=False) == {
            "status": "met",
            "action": "PASS",
            "stale_poam_open": False,
        }
        assert resolve_poam_outcome(passed=True, poam_open=True) == {
            "status": "met_poam_open_stale",
            "action": "PASS",
            "stale_poam_open": True,
        }
        assert resolve_poam_outcome(passed=False, poam_open=True) == {
            "status": "not_met_known_gap",
            "action": "SKIP",
            "stale_poam_open": False,
        }
        assert resolve_poam_outcome(passed=False, poam_open=False) == {
            "status": "regression_failed",
            "action": "FAIL",
            "stale_poam_open": False,
        }

    def test_scrub_data_redacts_nested_tokens(self) -> None:
        fake_pat = "ghp_" + "a" * 36
        payload = {
            "header": f"Bearer {fake_pat}",
            "nested": [fake_pat, 42, True],
        }
        cleaned = scrub_data(payload)
        assert "ghp_" not in json.dumps(cleaned)
        assert cleaned["nested"][1] == 42


class TestObservationRecorder:
    def setup_method(self) -> None:
        RedactionListener._extra_literals.clear()
        RedactionListener._extra_patterns.clear()

    def test_recorder_requires_start_before_record_or_write(self) -> None:
        rec = PoamObservationRecorder()
        with pytest.raises(RuntimeError, match="Start Poam Observation Run"):
            rec.record_poam_observation("c1", "CM-2", "101", True)
        with pytest.raises(RuntimeError, match="Start Poam Observation Run"):
            rec.write_poam_observations()

    def test_recorder_rejects_invalid_tier_and_git_dir(self, tmp_path: Path) -> None:
        rec = PoamObservationRecorder()
        with pytest.raises(ValueError, match="Invalid compliance tier"):
            rec.start_poam_observation_run(str(tmp_path / "run"), tier="z")
        with pytest.raises(ValueError, match="output_dir must be a non-empty"):
            rec.start_poam_observation_run("   ")
        git_sub = tmp_path / ".git" / "obs"
        with pytest.raises(ValueError, match=r"inside \.git"):
            rec.start_poam_observation_run(str(git_sub))

    def test_recorder_rejects_filename_traversal_and_symlinks(
        self, tmp_path: Path
    ) -> None:
        out_dir = tmp_path / "obs"
        rec = PoamObservationRecorder(str(out_dir))
        rec.start_poam_observation_run(str(out_dir), run_id="r1", tier="a")
        for bad in ("../escape.json", "sub/nested.json", "notes.txt", "..json", ""):
            with pytest.raises(ValueError, match="basename"):
                rec.write_poam_observations(bad)

        outside = tmp_path / "outside.json"
        outside.write_text("{}", encoding="utf-8")
        link = out_dir / "linked.json"
        link.symlink_to(outside)
        with pytest.raises(ValueError, match="symlink"):
            rec.write_poam_observations("linked.json")

    def test_evaluate_poam_check_semantics_and_redacted_file_output(
        self, tmp_path: Path
    ) -> None:
        out_dir = tmp_path / "run1"
        rec = PoamObservationRecorder()
        run_id = rec.start_poam_observation_run(str(out_dir), tier="a")
        assert run_id.startswith("poam-")

        fake_secret = "ghs_" + "z" * 30
        # 1. Met
        e1 = rec.evaluate_poam_check(
            "chk-met",
            "CM-6",
            "10",
            passed=True,
            poam_open=False,
            summary=f"Checked with {fake_secret}",
        )
        assert e1["status"] == "met"
        assert "ghs_" not in e1["summary"]

        # 2. Stale poam-open (passes without fail_on_stale_open, fails when strict)
        e2 = rec.evaluate_poam_check(
            "chk-stale", "CM-7(5)", "11", passed=True, poam_open=True
        )
        assert e2["stale_poam_open"] is True
        with pytest.raises(AssertionError, match="stale tag"):
            rec.evaluate_poam_check(
                "chk-stale-strict",
                "CM-7(5)",
                "11",
                passed=True,
                poam_open=True,
                fail_on_stale_open=True,
            )

        # 3. Known open gap -> SkipExecution
        with pytest.raises(SkipExecution, match="not_met_known_gap"):
            rec.evaluate_poam_check(
                "chk-gap",
                "CM-3(1)",
                "12",
                passed=False,
                poam_open=True,
                summary="Ruleset pending admin enablement",
            )

        # 4. Regression -> AssertionError
        with pytest.raises(AssertionError, match="Compliance check failed"):
            rec.evaluate_poam_check(
                "chk-reg",
                "SI-4(2)",
                "13",
                passed=False,
                poam_open=False,
                summary="Alerting disabled",
            )

        out_path = Path(rec.write_poam_observations("summary.json"))
        assert out_path.is_file()
        raw_text = out_path.read_text(encoding="utf-8")
        assert "ghs_" not in raw_text
        written = json.loads(raw_text)
        assert written["total"] == 5
        assert written["counts"] == {
            "met": 1,
            "met_poam_open_stale": 2,
            "not_met_known_gap": 1,
            "regression_failed": 1,
        }


class TestPreflightAndTagContract:
    def test_preflight_checks_boolean_env_presence_without_leaking_values(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        secret_val = "ghu_" + "k" * 30
        monkeypatch.setenv("SYNTHETIC_PRESENT_VAR", secret_val)
        monkeypatch.delenv("SYNTHETIC_MISSING_VAR", raising=False)

        res = run_poam_preflight(
            tmp_path / "pre",
            tier="b",
            required_env_vars=["SYNTHETIC_PRESENT_VAR", "SYNTHETIC_MISSING_VAR"],
        )
        assert res["ok"] is False
        assert res["env_presence"] == {
            "SYNTHETIC_PRESENT_VAR": True,
            "SYNTHETIC_MISSING_VAR": False,
        }
        assert res["missing_env_vars"] == ["SYNTHETIC_MISSING_VAR"]
        assert secret_val not in json.dumps(res)

        rec = PoamObservationRecorder()
        with pytest.raises(RuntimeError, match="SYNTHETIC_MISSING_VAR"):
            rec.run_poam_preflight_check(
                str(tmp_path / "pre"),
                tier="b",
                required_env_vars=["SYNTHETIC_MISSING_VAR"],
            )
        with pytest.raises(ValueError, match="Invalid compliance tier"):
            run_poam_preflight(tmp_path / "pre", tier="invalid")

    def test_tag_contract_validates_suites_and_reports_violations(
        self, tmp_path: Path
    ) -> None:
        parsed = parse_compliance_tags(
            ["control:CM-3(1)", "poam:42", "tier:a", "poam-open", "extra"]
        )
        assert parsed == {
            "controls": ["CM-3(1)"],
            "poams": ["42"],
            "tiers": ["a"],
            "poam_open": True,
        }

        good_dir = tmp_path / "good"
        good_dir.mkdir()
        (good_dir / "change_control.robot").write_text(
            "*** Settings ***\n"
            "Test Tags    tier:a\n\n"
            "*** Test Cases ***\n"
            "Verify Branch Ruleset\n"
            "    [Tags]    control:CM-3(1)    poam:101    poam-open\n"
            "    No Operation\n",
            encoding="utf-8",
        )
        assert validate_robot_suite_tags(good_dir) == []
        assert_compliance_tag_contract(good_dir)

        bad_suite = tmp_path / "bad.robot"
        bad_suite.write_text(
            "*** Test Cases ***\n"
            "Missing All Compliance Tags\n"
            "    No Operation\n"
            "Two Tiers Tagged\n"
            "    [Tags]    control:AC-2    poam:99    tier:a    tier:b\n"
            "    No Operation\n",
            encoding="utf-8",
        )
        violations = validate_robot_suite_tags(bad_suite)
        assert len(violations) == 4
        with pytest.raises(TagContractError, match="missing required control:<ID>"):
            assert_compliance_tag_contract(bad_suite)

        empty_dir = tmp_path / "empty"
        empty_dir.mkdir()
        empty_v = validate_robot_suite_tags(empty_dir)
        assert len(empty_v) == 1 and "no test cases" in empty_v[0].reason

        with pytest.raises(FileNotFoundError):
            validate_robot_suite_tags(tmp_path / "nonexistent.robot")
        with pytest.raises(ValueError, match="At least one"):
            assert_compliance_tag_contract()
