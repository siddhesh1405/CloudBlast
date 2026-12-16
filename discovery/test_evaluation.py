"""Tests for the offline experimental evaluation framework."""

import json

import pytest

from detection.finding_registry import all_detector_finding_codes
from evaluation.evaluation_engine import run_evaluation, save_evaluation_report
from evaluation.metrics import classification_metrics, set_classification_metrics
from evaluation.scenario_dataset import build_scenario_dataset


def test_dataset_covers_every_declared_detector_code():
    scenarios = build_scenario_dataset()
    covered = set().union(*(set(item["expected_finding_codes"]) for item in scenarios))
    assert covered == all_detector_finding_codes()
    assert len(scenarios) == 22
    assert all(item["synthetic"] is True and item["event_type"] for item in scenarios)
    assert {item["scenario_type"] for item in scenarios} >= {"configuration_change", "resource_failure", "security"}
    assert all(isinstance(item["assumptions"], list) and "synthetic" in item["evidence"] for item in scenarios)


def test_dataset_is_fresh_and_does_not_share_mutable_state():
    first = build_scenario_dataset()
    first[0]["dependency_map"]["resources"].clear()
    second = build_scenario_dataset()
    assert second[0]["dependency_map"]["resources"]


def test_classification_metrics_perfect_case():
    result = classification_metrics(4, 0, 0)
    assert result["precision"] == 1.0
    assert result["recall"] == 1.0
    assert result["f1_score"] == 1.0


def test_classification_metrics_zero_division_is_safe():
    result = classification_metrics(0, 0, 0)
    assert result["precision"] == 0.0
    assert result["recall"] == 0.0
    assert result["f1_score"] == 0.0


def test_set_metrics_counts_false_positive_and_false_negative():
    result = set_classification_metrics({"A", "B"}, {"A", "C"})
    assert result["true_positive"] == 1
    assert result["false_positive"] == 1
    assert result["false_negative"] == 1


def test_evaluation_runs_all_scenarios_and_covers_registry():
    report = run_evaluation()
    assert report["scenario_count"] == 22
    assert report["aws_api_calls"] is False
    assert report["aws_modifications"] is False
    assert report["self_healing_executed"] is False
    assert report["dataset"]["unexercised_codes"] == []
    assert report["metrics"]["recovery_supported_code_count"] == 11
    assert report["metrics"]["recovery_unsupported_code_count"] == 10


def test_current_detectors_match_all_encoded_synthetic_ground_truth():
    report = run_evaluation()
    assert report["metrics"]["detection_micro"]["false_positive"] == 0
    assert report["metrics"]["detection_micro"]["false_negative"] == 0
    assert report["metrics"]["detection_scenario_exact_match_rate"] == 1.0


def test_root_cause_top_candidate_matches_single_fault_resource():
    report = run_evaluation()
    evaluated = [item for item in report["scenario_results"] if item["diagnosis"]["evaluated"]]
    assert len(evaluated) == 21
    assert all(item["diagnosis"]["correct"] for item in evaluated)


def test_route_table_impact_fixture_is_evaluated_against_expected_subnet():
    report = run_evaluation()
    result = next(item for item in report["scenario_results"] if item["scenario_id"] == "NET-01-BLACKHOLE-ROUTE")
    assert result["impact"]["evaluated"] is True
    assert result["impact"]["expected_resource_ids"] == ["subnet-associated"]
    assert result["impact"]["observed_resource_ids"] == ["subnet-associated"]
    assert result["impact"]["f1_score"] == 1.0


def test_recovery_mapping_is_evaluated_without_enabling_execution():
    report = run_evaluation()
    assert report["metrics"]["recovery_scenario_rule_mapping_accuracy"] == 1.0
    assert report["metrics"]["recovery_scenarios_execution_disabled"] is True
    assert all(not item["recovery"]["execution_enabled"] for item in report["scenario_results"])


def test_empty_scenario_list_is_rejected():
    with pytest.raises(ValueError, match="non-empty"):
        run_evaluation([])


def test_report_saves_as_valid_json(tmp_path):
    report = run_evaluation()
    destination = tmp_path / "evaluation" / "report.json"
    saved = save_evaluation_report(report, destination)
    assert destination.exists()
    assert saved == str(destination)
    loaded = json.loads(destination.read_text(encoding="utf-8"))
    assert loaded["schema_version"] == 1
    assert loaded["scenario_count"] == 22


def test_save_rejects_invalid_report(tmp_path):
    with pytest.raises(ValueError, match="Unsupported"):
        save_evaluation_report({}, tmp_path / "invalid.json")
