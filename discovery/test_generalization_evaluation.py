import pytest

from evaluation.held_out_root_cause_dataset import build_held_out_root_cause_scenarios
from evaluation.generalization_evaluator import (
    _validate_held_out_scenarios,
    run_generalization_evaluation,
)


def test_held_out_dataset_has_unique_scenario_ids_and_split_marker():
    scenarios = build_held_out_root_cause_scenarios()
    ids = [item["scenario_id"] for item in scenarios]
    assert len(ids) == len(set(ids))
    assert all(item["split"] == "held_out" for item in scenarios)


def test_held_out_dataset_is_disjoint_from_batch11_reference_dataset():
    _validate_held_out_scenarios(build_held_out_root_cause_scenarios())


def test_held_out_dataset_covers_required_generalisation_conditions():
    tags = {
        tag for item in build_held_out_root_cause_scenarios()
        for tag in item["tags"]
    }
    assert {
        "multi_hop", "simultaneous_failures", "multiple_roots",
        "unknown_relationship", "sparse_telemetry", "severity_trap",
        "negative_control", "cycle",
    }.issubset(tags)


def test_generalisation_report_is_explicitly_held_out_and_offline():
    report = run_generalization_evaluation()
    assert report["held_out"] is True
    assert report["mode"] == "synthetic_offline_held_out_root_cause_generalisation"
    assert report["aws_api_calls"] is False
    assert report["aws_modifications"] is False
    assert report["self_healing_executed"] is False


def test_generalisation_report_contains_three_comparable_rankers():
    metrics = run_generalization_evaluation()["metrics"]
    for prefix in ("legacy_cloudblast", "improved_cloudblast", "severity_only"):
        assert f"{prefix}_top_1_accuracy" in metrics
        assert f"{prefix}_top_3_accuracy" in metrics
        assert f"{prefix}_mrr" in metrics


def test_held_out_report_includes_all_scenarios_and_cases():
    report = run_generalization_evaluation()
    assert report["scenario_count"] == 12
    assert report["labelled_case_count"] == 13
    assert report["finding_count"] == 31


def test_healthy_negative_control_is_included_but_has_no_labelled_case():
    scenario = next(
        item for item in build_held_out_root_cause_scenarios()
        if item["scenario_id"] == "HOLD-12-HEALTHY-NEGATIVE-CONTROL"
    )
    assert scenario["findings"] == []
    assert scenario["cases"] == []


def test_validator_rejects_reference_split_marker():
    scenarios = build_held_out_root_cause_scenarios()
    scenarios[0]["split"] = "training"
    with pytest.raises(ValueError, match="held_out"):
        _validate_held_out_scenarios(scenarios)


def test_validator_rejects_unknown_finding_reference():
    scenarios = build_held_out_root_cause_scenarios()
    scenarios[0]["cases"][0]["finding_ids"].append("not-present")
    with pytest.raises(ValueError, match="unknown finding"):
        _validate_held_out_scenarios(scenarios)


def test_validator_rejects_duplicate_scenario_ids():
    scenarios = build_held_out_root_cause_scenarios()
    scenarios[1]["scenario_id"] = scenarios[0]["scenario_id"]
    with pytest.raises(ValueError, match="unique"):
        _validate_held_out_scenarios(scenarios)


def test_validator_rejects_expected_root_without_observed_finding():
    scenarios = build_held_out_root_cause_scenarios()
    scenarios[0]["cases"][0]["expected_root_resource_ids"] = ["not-observed"]
    with pytest.raises(ValueError, match="finding-bearing"):
        _validate_held_out_scenarios(scenarios)
