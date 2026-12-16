import pytest

from diagnosis.root_cause_analyzer import analyse_root_causes
from evaluation.root_cause_dataset import build_root_cause_scenarios
from evaluation.root_cause_evaluator import run_root_cause_evaluation


def test_dependency_evidence_strategy_improves_top_one_on_reference_dataset():
    report = run_root_cause_evaluation()
    metrics = report["metrics"]
    assert metrics["improved_cloudblast_top_1_accuracy"] > metrics["legacy_cloudblast_top_1_accuracy"]
    assert metrics["improved_cloudblast_top_1_accuracy"] > metrics["severity_only_top_1_accuracy"]


def test_improved_strategy_reports_explainable_score_components():
    scenario = build_root_cause_scenarios()[2]
    report = analyse_root_causes(
        scenario["dependency_map"],
        {"findings": scenario["findings"]},
        ranking_strategy="dependency_evidence",
    )
    candidate = report["diagnoses"][0]["root_cause_candidates"][0]
    breakdown = candidate["score_breakdown"]
    assert "downstream_support_score" in breakdown
    assert "upstream_symptom_position_penalty" in breakdown
    assert candidate["ranking_explanation"]


def test_legacy_strategy_remains_default_and_explicitly_selectable():
    scenario = build_root_cause_scenarios()[0]
    default = analyse_root_causes(
        scenario["dependency_map"], {"findings": scenario["findings"]}
    )
    explicit = analyse_root_causes(
        scenario["dependency_map"],
        {"findings": scenario["findings"]},
        ranking_strategy="legacy",
    )
    assert default["diagnoses"][0]["root_cause_candidates"] == (
        explicit["diagnoses"][0]["root_cause_candidates"]
    )


def test_unknown_relationships_do_not_create_causal_support():
    graph = {
        "resources": [
            {"id": "root", "type": "TestResource"},
            {"id": "symptom", "type": "TestResource"},
        ],
        "dependencies": [{
            "source": "root", "source_type": "TestResource",
            "target": "symptom", "target_type": "TestResource",
            "relationship": "unknown_link",
        }],
    }
    findings = [
        {"finding_id": "f1", "resource_id": "root",
         "resource_type": "TestResource", "severity": "HIGH"},
        {"finding_id": "f2", "resource_id": "symptom",
         "resource_type": "TestResource", "severity": "LOW"},
    ]
    report = analyse_root_causes(
        graph, {"findings": findings}, ranking_strategy="dependency_evidence"
    )
    by_id = {
        item["resource_id"]: item
        for item in report["diagnoses"][0]["root_cause_candidates"]
    }
    assert by_id["root"]["score_breakdown"]["downstream_finding_resource_count"] == 0
    assert by_id["symptom"]["score_breakdown"]["upstream_finding_resource_count"] == 0


def test_invalid_ranking_strategy_is_rejected():
    scenario = build_root_cause_scenarios()[0]
    with pytest.raises(ValueError, match="ranking_strategy"):
        analyse_root_causes(
            scenario["dependency_map"],
            {"findings": scenario["findings"]},
            ranking_strategy="oracle",
        )


def test_improved_report_keeps_legacy_and_baseline_metrics_separate():
    report = run_root_cause_evaluation()
    metrics = report["metrics"]
    assert "legacy_cloudblast_top_1_accuracy" in metrics
    assert "improved_cloudblast_top_1_accuracy" in metrics
    assert "severity_only_top_1_accuracy" in metrics
    assert report["ranking_methodology"]["unknown_relationships"]



def test_dependency_evidence_traverses_unobserved_intermediate_resources():
    scenario = build_root_cause_scenarios()[3]
    report = analyse_root_causes(
        scenario["dependency_map"],
        {"findings": scenario["findings"]},
        ranking_strategy="dependency_evidence",
    )
    candidates = report["diagnoses"][0]["root_cause_candidates"]
    assert candidates[0]["resource_id"] == "root"
    root_candidate = candidates[0]
    assert root_candidate["score_breakdown"]["downstream_finding_resource_count"] == 2
    assert max(root_candidate["score_breakdown"]["downstream_finding_distances"].values()) == 3


def test_legacy_benchmark_metrics_remain_reproducible():
    metrics = run_root_cause_evaluation()["metrics"]
    assert metrics["legacy_cloudblast_top_1_accuracy"] == 0.70
    assert metrics["legacy_cloudblast_top_3_accuracy"] == 1.0
    assert metrics["legacy_cloudblast_mrr"] == 0.8333
