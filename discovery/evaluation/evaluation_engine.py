"""Run deterministic synthetic evaluation against the existing CloudBlast engines."""

import json
import time
from datetime import datetime, timezone
from pathlib import Path

from detection.detection_engine import run_detection
from detection.finding_registry import all_detector_finding_codes
from diagnosis.root_cause_analyzer import analyse_root_causes
from recovery.recovery_decision_engine import RECOVERY_RULES, generate_recovery_decisions
from evaluation.metrics import classification_metrics, set_classification_metrics
from evaluation.scenario_dataset import build_scenario_dataset

SCHEMA_VERSION = 1
ENGINE_NAME = "CloudBlast Synthetic Evaluation Engine"


def _resource_ids(items):
    return sorted({item.get("resource_id") for item in items if item.get("resource_id")})


def _evaluate_scenario(scenario, include_impact=True):
    started = time.perf_counter()
    detection_report = run_detection(
        scenario["dependency_map"],
        include_impact=include_impact,
    )
    detection_seconds = time.perf_counter() - started

    observed_codes = sorted({item.get("code") for item in detection_report["findings"] if item.get("code")})
    expected_codes = scenario["expected_finding_codes"]
    detection_metrics = set_classification_metrics(expected_codes, observed_codes)

    diagnosis_started = time.perf_counter()
    diagnosis_report = analyse_root_causes(scenario["dependency_map"], detection_report)
    diagnosis_seconds = time.perf_counter() - diagnosis_started

    expected_root = scenario.get("expected_root_resource_id")
    predicted_roots = [
        diagnosis.get("primary_candidate", {}).get("resource_id")
        for diagnosis in diagnosis_report.get("diagnoses", [])
    ]
    root_evaluated = expected_root is not None
    root_correct = bool(root_evaluated and expected_root in predicted_roots)

    impact_result = {"evaluated": False}
    if "expected_impact_resource_ids" in scenario:
        expected_impact = scenario["expected_impact_resource_ids"]
        actual_impact = []
        for finding in detection_report["findings"]:
            impact = finding.get("impact", {})
            if impact.get("status") == "analysed":
                actual_impact.extend(_resource_ids(impact.get("affected_resources", [])))
        impact_metrics = set_classification_metrics(expected_impact, actual_impact)
        impact_result = {
            "evaluated": True,
            "expected_resource_ids": expected_impact,
            "observed_resource_ids": sorted(set(actual_impact)),
            **impact_metrics,
        }

    recovery_started = time.perf_counter()
    recovery_report = generate_recovery_decisions(diagnosis_report)
    recovery_seconds = time.perf_counter() - recovery_started
    proposed_codes = sorted({
        decision.get("finding_code")
        for decision in recovery_report.get("decisions", [])
        if decision.get("status") == "PROPOSED"
    })
    expected_supported_codes = sorted(set(expected_codes) & set(RECOVERY_RULES))
    recovery_correct = set(proposed_codes) == set(expected_supported_codes)

    return {
        "scenario_id": scenario["scenario_id"],
        "category": scenario["category"],
        "expected_finding_codes": expected_codes,
        "observed_finding_codes": observed_codes,
        "detection": {
            **detection_metrics,
            "exact_match": expected_codes == observed_codes,
        },
        "diagnosis": {
            "evaluated": root_evaluated,
            "expected_root_resource_id": expected_root,
            "predicted_root_resource_ids": predicted_roots,
            "correct": root_correct if root_evaluated else None,
            "diagnosis_count": diagnosis_report.get("diagnosis_count", 0),
        },
        "impact": impact_result,
        "recovery": {
            "expected_supported_finding_codes": expected_supported_codes,
            "proposed_finding_codes": proposed_codes,
            "correct_rule_coverage": recovery_correct,
            "execution_enabled": recovery_report.get("summary", {}).get("execution_enabled", False),
        },
        "timing_seconds": {
            "detection": round(detection_seconds, 6),
            "diagnosis": round(diagnosis_seconds, 6),
            "recovery_decision": round(recovery_seconds, 6),
            "total": round(detection_seconds + diagnosis_seconds + recovery_seconds, 6),
        },
    }


def run_evaluation(scenarios=None, include_impact=True):
    """Evaluate detection, root-cause ranking, impact and recovery-rule coverage.

    The runner accepts synthetic dependency maps only. It never creates an AWS
    session. It evaluates recovery rule recommendations offline.
    """
    scenarios = build_scenario_dataset() if scenarios is None else scenarios
    if not isinstance(scenarios, list) or not scenarios:
        raise ValueError("Scenarios must be a non-empty list.")

    results = [_evaluate_scenario(item, include_impact=include_impact) for item in scenarios]

    expected_codes = set()
    observed_codes = set()
    tp = fp = fn = 0
    exact_matches = 0
    for result in results:
        expected = set(result["expected_finding_codes"])
        observed = set(result["observed_finding_codes"])
        expected_codes.update(expected)
        observed_codes.update(observed)
        tp += len(expected & observed)
        fp += len(observed - expected)
        fn += len(expected - observed)
        exact_matches += int(result["detection"]["exact_match"])

    root_results = [item["diagnosis"] for item in results if item["diagnosis"]["evaluated"]]
    impact_results = [item["impact"] for item in results if item["impact"]["evaluated"]]
    recovery_results = [item["recovery"] for item in results]

    declared_codes = all_detector_finding_codes()
    supported_codes = declared_codes & set(RECOVERY_RULES)
    unsupported_codes = declared_codes - set(RECOVERY_RULES)

    impact_tp = sum(item["true_positive"] for item in impact_results)
    impact_fp = sum(item["false_positive"] for item in impact_results)
    impact_fn = sum(item["false_negative"] for item in impact_results)

    return {
        "schema_version": SCHEMA_VERSION,
        "engine": ENGINE_NAME,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "synthetic_offline_evaluation",
        "aws_api_calls": False,
        "aws_modifications": False,
        "self_healing_executed": False,
        "scenario_count": len(results),
        "dataset": {
            "scenario_ids": [item["scenario_id"] for item in scenarios],
            "declared_detector_code_count": len(declared_codes),
            "codes_exercised": sorted(expected_codes),
            "unexercised_codes": sorted(declared_codes - expected_codes),
        },
        "metrics": {
            "detection_micro": classification_metrics(tp, fp, fn),
            "detection_scenario_exact_match_rate": round(exact_matches / len(results), 4),
            "detection_scenario_exact_matches": exact_matches,
            "root_cause_top1_accuracy": round(
                sum(bool(item["correct"]) for item in root_results) / len(root_results), 4
            ) if root_results else None,
            "root_cause_evaluated_scenarios": len(root_results),
            "impact_micro": classification_metrics(impact_tp, impact_fp, impact_fn),
            "impact_evaluated_scenarios": len(impact_results),
            "recovery_registry_coverage": round(len(supported_codes) / len(declared_codes), 4) if declared_codes else 1.0,
            "recovery_supported_code_count": len(supported_codes),
            "recovery_unsupported_code_count": len(unsupported_codes),
            "recovery_scenario_rule_mapping_accuracy": round(
                sum(bool(item["correct_rule_coverage"]) for item in recovery_results) / len(recovery_results), 4
            ),
            "recovery_scenarios_execution_disabled": all(not item["execution_enabled"] for item in recovery_results),
        },
        "recovery_registry": {
            "supported_codes": sorted(supported_codes),
            "unsupported_codes": sorted(unsupported_codes),
        },
        "scenario_results": results,
        "interpretation_notes": [
            "These are deterministic synthetic fixtures, not a representative sample of production AWS workloads.",
            "Detection metrics measure agreement with the explicitly encoded scenario labels.",
            "Root-cause top-1 accuracy is evaluated only for scenarios with an expected root resource.",
            "Impact metrics are evaluated only for scenarios with explicit expected impact resource IDs.",
            "Recovery metrics measure rule mapping, not real remediation success.",
            "Timing values are local execution measurements and are not cloud-scale latency benchmarks.",
        ],
    }


def save_evaluation_report(report, file_path):
    if not isinstance(report, dict) or report.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("Unsupported evaluation report.")
    path = Path(file_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
    temporary.replace(path)
    return str(path)
