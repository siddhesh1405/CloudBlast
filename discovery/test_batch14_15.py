import copy

import pytest

from evaluation.integration_dataset import (
    build_integration_scenarios, build_scalability_map
)
from evaluation.integration_evaluator import run_integration_evaluation
from evaluation.performance_evaluator import run_performance_evaluation
from detection.detection_engine import run_detection


def test_end_to_end_integration_expectations_pass():
    report = run_integration_evaluation()
    assert report["summary"]["all_scenario_expectations_passed"] is True
    assert report["summary"]["finding_code_scenarios_passed"] == 4
    assert report["summary"]["recovery_mapping_scenarios_passed"] == 4
    assert report["summary"]["all_pipeline_integrity_checks_passed"] is True


def test_pipeline_preserves_finding_identity_across_stages():
    report = run_integration_evaluation()
    for scenario in report["scenarios"]:
        checks = scenario["integrity_checks"]
        assert checks["finding_ids_unique"]
        assert checks["diagnosis_finding_references_valid"]
        assert checks["recovery_finding_references_valid"]


def test_healthy_control_produces_no_findings_or_decisions():
    scenario = next(
        item for item in build_integration_scenarios()
        if item["scenario_id"] == "E2E-HEALTHY-CONTROL"
    )
    from evaluation.integration_evaluator import _run_pipeline
    detection, diagnosis, recovery, _ = _run_pipeline(scenario["dependency_map"])
    assert detection["findings"] == []
    assert diagnosis["diagnoses"] == []
    assert recovery["decisions"] == []


def test_recovery_recommendations_never_enable_execution():
    report = run_integration_evaluation()
    for scenario in report["scenarios"]:
        assert scenario["integrity_checks"]["all_recovery_execution_disabled"]






def test_integration_report_explicitly_disables_aws_operations():
    report = run_integration_evaluation()
    assert report["aws_api_calls"] is False
    assert report["aws_modifications"] is False
    assert report["self_healing_execution"] is False


def test_duplicate_scenario_ids_are_rejected():
    scenarios = build_integration_scenarios()
    scenarios[1]["scenario_id"] = scenarios[0]["scenario_id"]
    with pytest.raises(ValueError):
        run_integration_evaluation(scenarios)


def test_malformed_dependency_map_is_rejected():
    scenarios = build_integration_scenarios()
    scenarios[0]["dependency_map"] = {"resources": []}
    with pytest.raises(ValueError):
        run_integration_evaluation(scenarios)


def test_detection_rejects_duplicate_or_missing_resource_identity():
    with pytest.raises(ValueError):
        run_detection({"resources": [{"type": "S3Bucket"}], "dependencies": []})


def test_scalability_map_has_expected_chain_shape():
    graph = build_scalability_map(12)
    assert len(graph["resources"]) == 12
    assert len(graph["dependencies"]) == 11
    assert graph["dependencies"][0]["relationship"] == "depends_on"


def test_performance_evaluation_reports_each_stage_and_memory():
    report = run_performance_evaluation(sizes=[5, 10], repeats=2)
    assert report["aws_api_calls"] is False
    assert [item["resource_count"] for item in report["benchmarks"]] == [5, 10]
    for item in report["benchmarks"]:
        assert item["integrity_checks_passed"] is True
        assert item["finding_count"] == item["resource_count"]
        assert item["recovery_decision_count"] == item["finding_count"]
        assert item["median_peak_traced_memory_bytes"] > 0
        assert set(item["median_stage_timings_seconds"]) == {
            "detection_seconds", "diagnosis_seconds",
            "recovery_decision_seconds", "total_seconds"
        }


def test_performance_evaluation_rejects_invalid_sizes():
    with pytest.raises(ValueError):
        run_performance_evaluation(sizes=[0], repeats=1)


def test_performance_evaluation_rejects_invalid_repeat_count():
    with pytest.raises(ValueError):
        run_performance_evaluation(sizes=[5], repeats=0)
