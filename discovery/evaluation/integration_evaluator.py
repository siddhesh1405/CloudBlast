"""End-to-end integration and robustness evaluation for CloudBlast.

All scenarios are synthetic and offline. No AWS session is created.
"""
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
import json

from detection.detection_engine import run_detection
from diagnosis.root_cause_analyzer import analyse_root_causes
from recovery.recovery_decision_engine import generate_recovery_decisions
from evaluation.integration_dataset import build_integration_scenarios

SCHEMA_VERSION = 1


def _resource_lookup(dependency_map):
    return {(item["type"], item["id"]) for item in dependency_map["resources"]}


def _run_pipeline(dependency_map):
    timings = {}
    started = perf_counter()
    detection = run_detection(dependency_map, include_impact=True)
    timings["detection_seconds"] = perf_counter() - started

    started = perf_counter()
    diagnosis = analyse_root_causes(
        dependency_map, detection, ranking_strategy="dependency_evidence"
    )
    timings["diagnosis_seconds"] = perf_counter() - started

    started = perf_counter()
    recovery = generate_recovery_decisions(diagnosis)
    timings["recovery_decision_seconds"] = perf_counter() - started
    timings["total_seconds"] = sum(timings.values())
    return detection, diagnosis, recovery, timings


def _check_pipeline_integrity(dependency_map, detection, diagnosis, recovery):
    findings = detection["findings"]
    finding_ids = [item["finding_id"] for item in findings]
    if len(finding_ids) != len(set(finding_ids)):
        raise AssertionError("Detection produced duplicate finding IDs.")
    finding_id_set = set(finding_ids)
    resource_keys = _resource_lookup(dependency_map)

    for finding in findings:
        if (finding["resource_type"], finding["resource_id"]) not in resource_keys:
            raise AssertionError("Finding references a resource absent from the dependency map.")

    diagnosis_finding_ids = {
        evidence["finding_id"]
        for item in diagnosis["diagnoses"]
        for evidence in item["evidence"]
    }
    if not diagnosis_finding_ids.issubset(finding_id_set):
        raise AssertionError("Diagnosis references a finding absent from detection output.")

    decision_finding_ids = {
        item["finding_id"] for item in recovery["decisions"]
        if item.get("finding_id")
    }
    if not decision_finding_ids.issubset(finding_id_set):
        raise AssertionError("Recovery decision references a finding absent from detection output.")

    for decision in recovery["decisions"]:
        if decision.get("approval", {}).get("execution_enabled") is not False:
            raise AssertionError("Recovery execution must remain disabled.")

    return {
        "finding_ids_unique": True,
        "finding_resource_references_valid": True,
        "diagnosis_finding_references_valid": True,
        "recovery_finding_references_valid": True,
        "all_recovery_execution_disabled": True,
        "resource_count": len(resource_keys),
        "finding_count": len(findings),
        "diagnosis_count": diagnosis["diagnosis_count"],
        "recovery_decision_count": recovery["summary"]["total_decisions"],
    }


def run_integration_evaluation(scenarios=None, output_dir=None):
    scenarios = build_integration_scenarios() if scenarios is None else scenarios
    if not isinstance(scenarios, list) or not scenarios:
        raise ValueError("Integration scenarios must be a non-empty list.")
    ids = [item.get("scenario_id") for item in scenarios if isinstance(item, dict)]
    if len(ids) != len(scenarios) or any(not item for item in ids) or len(set(ids)) != len(ids):
        raise ValueError("Scenario IDs must be present and unique.")

    results = []
    total_findings = total_diagnoses = total_decisions = 0
    all_checks_passed = True
    for scenario in scenarios:
        dependency_map = deepcopy(scenario.get("dependency_map"))
        if not isinstance(dependency_map, dict):
            raise ValueError("Each scenario must contain a dependency_map.")
        detection, diagnosis, recovery, timings = _run_pipeline(dependency_map)
        checks = _check_pipeline_integrity(dependency_map, detection, diagnosis, recovery)
        observed_codes = sorted({item["code"] for item in detection["findings"]})
        expected_codes = sorted(scenario.get("expected_codes", []))
        observed_decision_codes = sorted({item["finding_code"] for item in recovery["decisions"]})
        expected_decision_codes = sorted(scenario.get("expected_decision_codes", []))
        code_match = observed_codes == expected_codes
        decision_match = observed_decision_codes == expected_decision_codes
        all_checks_passed = all_checks_passed and code_match and decision_match
        total_findings += len(detection["findings"])
        total_diagnoses += diagnosis["diagnosis_count"]
        total_decisions += recovery["summary"]["total_decisions"]
        results.append({
            "scenario_id": scenario["scenario_id"],
            "description": scenario.get("description", ""),
            "expected_finding_codes": expected_codes,
            "observed_finding_codes": observed_codes,
            "finding_codes_match": code_match,
            "expected_recovery_finding_codes": expected_decision_codes,
            "observed_recovery_finding_codes": observed_decision_codes,
            "recovery_decision_codes_match": decision_match,
            "integrity_checks": checks,
            "timing_seconds": {key: round(value, 8) for key, value in timings.items()},
            "aws_api_calls": False,
            "aws_modifications": False,
        })

    return {
        "schema_version": SCHEMA_VERSION,
        "engine": "CloudBlast End-to-End Integration Evaluator",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "synthetic_offline_integration_evaluation",
        "aws_api_calls": False,
        "aws_modifications": False,
        "self_healing_execution": False,
        "scenario_count": len(results),
        "summary": {
            "finding_code_scenarios_passed": sum(item["finding_codes_match"] for item in results),
            "recovery_mapping_scenarios_passed": sum(item["recovery_decision_codes_match"] for item in results),
            "all_pipeline_integrity_checks_passed": all(
                all(
                    value for value in item["integrity_checks"].values()
                    if isinstance(value, bool)
                )
                for item in results
            ),
            "all_scenario_expectations_passed": all_checks_passed,
            "total_findings": total_findings,
            "total_diagnoses": total_diagnoses,
            "total_recovery_decisions": total_decisions,
        },
        "scenarios": results,
        "interpretation_notes": [
            "Scenarios are controlled synthetic fixtures, not production incidents.",
            "Pipeline timing is local process timing and is not AWS API latency.",
        ],
    }


def save_report(report, path):
    if not isinstance(report, dict) or report.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("Unsupported integration report.")
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return str(target)
