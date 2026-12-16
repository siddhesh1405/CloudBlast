"""Tests for Batch 16.1 baseline validation."""
from evaluation.final_validation_evaluator import run_final_validation_baseline
from evaluation.integration_dataset import build_integration_scenarios, build_scalability_map


def test_synthetic_scenario_definitions_are_repeatable():
    assert build_integration_scenarios() == build_integration_scenarios()


def test_scalability_fixture_rejects_non_positive_size():
    for value in (0, -1):
        try:
            build_scalability_map(value)
        except ValueError:
            pass
        else:
            raise AssertionError("Expected non-positive resource count to be rejected")


def test_scalability_fixture_has_expected_chain_shape():
    fixture = build_scalability_map(7)
    assert len(fixture["resources"]) == 7
    assert len(fixture["dependencies"]) == 6


def test_batch16_1_baseline_passes_and_remains_offline():
    report = run_final_validation_baseline()
    assert report["all_checks_passed"] is True
    assert report["safety"]["aws_api_calls"] is False
    assert report["safety"]["aws_modifications"] is False
    assert report["safety"]["recovery_execution"] is False
    assert report["safety"]["self_healing"] == "disabled"
