"""Tests for consolidated CloudBlast Batch 16.2-16.7 validation."""
import pytest

from detection.detection_engine import run_detection
from evaluation.final_validation_suite import run_final_validation_suite
from evaluation.integration_dataset import build_integration_scenarios


def test_duplicate_resource_identity_is_rejected():
    fixture = {
        "resources": [
            {"type": "S3Bucket", "id": "same"},
            {"type": "S3Bucket", "id": "same"}
        ],
        "dependencies": []
    }
    with pytest.raises(ValueError, match="Duplicate resource identity"):
        run_detection(fixture)


def test_empty_graph_is_a_valid_no_finding_case():
    from evaluation.integration_evaluator import _run_pipeline
    detection, diagnosis, recovery, _ = _run_pipeline(
        {"resources": [], "dependencies": []}
    )
    assert detection["findings"] == []
    assert diagnosis["diagnosis_count"] == 0
    assert recovery["summary"]["total_decisions"] == 0
    assert recovery["summary"]["execution_enabled"] is False


def test_unknown_resource_type_is_ignored_without_failure():
    from evaluation.integration_evaluator import _run_pipeline
    detection, _, _, _ = _run_pipeline({
        "resources": [{"type": "UnrecognisedResource", "id": "unknown"}],
        "dependencies": []
    })
    assert detection["findings"] == []


def test_final_validation_all_stages_pass_on_default_synthetic_suite():
    report = run_final_validation_suite(stress_sizes=[10, 25], stress_repeats=1)
    assert report["all_checks_passed"] is True
    assert all(report["stage_checklist"].values())
    assert report["safety"]["aws_api_calls"] is False
    assert report["safety"]["aws_modifications"] is False
    assert report["safety"]["recovery_execution"] is False


def test_reproducibility_covers_all_integration_scenarios():
    report = run_final_validation_suite(stress_sizes=[5], stress_repeats=1)
    assert len(report["reproducibility"]["scenario_results"]) == len(
        build_integration_scenarios()
    )
    assert report["reproducibility"]["all_repeat_hashes_match"] is True


def test_invalid_stress_parameters_are_rejected():
    with pytest.raises(ValueError):
        run_final_validation_suite(stress_sizes=[0], stress_repeats=1)
    with pytest.raises(ValueError):
        run_final_validation_suite(stress_sizes=[5], stress_repeats=0)
