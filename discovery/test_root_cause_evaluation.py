import pytest

from evaluation.root_cause_dataset import build_root_cause_scenarios
from evaluation.root_cause_evaluator import run_root_cause_evaluation, _validate_scenario


def test_dataset_has_unique_scenario_ids_and_labelled_cases():
    scenarios = build_root_cause_scenarios()
    ids = [item["scenario_id"] for item in scenarios]
    assert len(ids) == len(set(ids))
    assert len(scenarios) == 10
    assert sum(len(item["cases"]) for item in scenarios) == 10


def test_dataset_covers_advanced_failure_patterns():
    tags = {tag for item in build_root_cause_scenarios() for tag in item["tags"]}
    assert {
        "simultaneous_failures", "cascading", "ambiguous_evidence",
        "negative_control", "multi_level"
    }.issubset(tags)


def test_evaluation_is_offline_and_returns_expected_structure():
    report = run_root_cause_evaluation()
    assert report["mode"] == "synthetic_offline_root_cause_evaluation"
    assert report["aws_api_calls"] is False
    assert report["aws_modifications"] is False
    assert report["self_healing_executed"] is False
    assert report["scenario_count"] == 10
    assert report["labelled_case_count"] == 10


def test_metrics_are_bounded():
    metrics = run_root_cause_evaluation()["metrics"]
    for value in metrics.values():
        assert 0.0 <= value <= 1.0


def test_severity_baseline_is_reported_separately():
    report = run_root_cause_evaluation()
    assert "severity_only_top_1_accuracy" in report["metrics"]
    assert "cloudblast_top_1_accuracy" in report["metrics"]


def test_disconnected_simultaneous_failures_are_separate_diagnoses():
    report = run_root_cause_evaluation()
    scenario = next(item for item in report["scenario_results"]
                    if item["scenario_id"] == "RCA-05-TWO-DISCONNECTED-ROOTS")
    assert scenario["diagnosis_count"] == 2
    assert scenario["labelled_case_count"] == 2
    assert all(case["cloudblast"]["diagnosis_found"] for case in scenario["cases"])


def test_multiple_roots_can_be_relevant_in_one_connected_case():
    report = run_root_cause_evaluation()
    case = next(item for item in report["case_results"]
                if item["case_id"] == "case-06")
    assert case["cloudblast"]["expected_root_count"] == 2


def test_negative_control_produces_no_diagnosis():
    report = run_root_cause_evaluation()
    scenario = next(item for item in report["scenario_results"]
                    if item["scenario_id"] == "RCA-10-HEALTHY-NEGATIVE-CONTROL")
    assert scenario["diagnosis_count"] == 0
    assert scenario["labelled_case_count"] == 0


def test_invalid_case_finding_reference_is_rejected():
    scenario = build_root_cause_scenarios()[0]
    scenario["cases"][0]["finding_ids"] = ["missing-finding"]
    with pytest.raises(ValueError, match="known finding IDs"):
        _validate_scenario(scenario)


def test_duplicate_scenario_ids_are_rejected():
    scenarios = build_root_cause_scenarios()
    scenarios[1]["scenario_id"] = scenarios[0]["scenario_id"]
    with pytest.raises(ValueError, match="unique"):
        run_root_cause_evaluation(scenarios)


def test_empty_scenario_list_is_rejected():
    with pytest.raises(ValueError, match="non-empty"):
        run_root_cause_evaluation([])
