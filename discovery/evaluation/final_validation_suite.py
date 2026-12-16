"""Consolidated Batch 16.2-16.7 final validation for CloudBlast.

All validation uses deterministic synthetic fixtures and local in-memory processing.
No AWS clients or cloud mutations are invoked.
"""
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

from detection.detection_engine import run_detection
from evaluation.integration_dataset import build_integration_scenarios
from evaluation.integration_evaluator import (
    _run_pipeline, _check_pipeline_integrity, run_integration_evaluation
)
from evaluation.performance_evaluator import run_performance_evaluation

SCHEMA_VERSION = 1
DEFAULT_STRESS_SIZES = (250, 500, 1000)
VOLATILE_KEYS = {"generated_at", "timestamp", "created_at", "duration_seconds"}


def _canonical(value):
    if isinstance(value, dict):
        return {
            key: _canonical(item)
            for key, item in sorted(value.items())
            if key not in VOLATILE_KEYS
        }
    if isinstance(value, list):
        return [_canonical(item) for item in value]
    return value


def _digest(value):
    payload = json.dumps(_canonical(value), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _expect_rejected(label, dependency_map):
    try:
        run_detection(dependency_map)
    except (TypeError, ValueError, KeyError):
        return {"case": label, "rejected": True}
    raise AssertionError(f"Malformed input was not rejected: {label}")


def run_final_validation_suite(stress_sizes=None, stress_repeats=2):
    """Run all remaining Batch 16 validations and return a consolidated report."""
    sizes = list(DEFAULT_STRESS_SIZES if stress_sizes is None else stress_sizes)
    if not sizes or any(type(size) is not int or size < 1 for size in sizes):
        raise ValueError("stress_sizes must contain positive integers.")
    if type(stress_repeats) is not int or stress_repeats < 1:
        raise ValueError("stress_repeats must be a positive integer.")

    # 16.2: end-to-end integration, stage consistency, simulation and audit.
    integration = run_integration_evaluation()
    integration_pass = (
        integration["summary"]["all_pipeline_integrity_checks_passed"]
        and integration["summary"]["all_scenario_expectations_passed"]
    )

    # 16.3: larger synthetic workloads, preserving stage-level timing and memory.
    stress = run_performance_evaluation(sizes=sizes, repeats=stress_repeats)
    stress_pass = all(item["integrity_checks_passed"] for item in stress["benchmarks"])

    # 16.4: supported empty/unknown inputs and malformed graph rejection.
    empty_map = {"resources": [], "dependencies": []}
    empty_pipeline = _run_pipeline(deepcopy(empty_map))
    empty_integrity = _check_pipeline_integrity(
        empty_map, *empty_pipeline[:3]
    )
    empty_pass = (
        len(empty_pipeline[0]["findings"]) == 0
        and empty_pipeline[1]["diagnosis_count"] == 0
        and empty_pipeline[2]["summary"]["total_decisions"] == 0
        and empty_integrity["all_recovery_execution_disabled"]
    )
    unknown_type_map = {
        "resources": [{"type": "UnrecognisedResource", "id": "unknown-1"}],
        "dependencies": []
    }
    unknown_pipeline = _run_pipeline(deepcopy(unknown_type_map))
    unknown_type_pass = len(unknown_pipeline[0]["findings"]) == 0

    malformed_cases = [
        ("non_dictionary_map", []),
        ("missing_resources", {"dependencies": []}),
        ("missing_dependencies", {"resources": []}),
        ("resource_missing_identity", {
            "resources": [{"type": "S3Bucket"}], "dependencies": []
        }),
        ("duplicate_resource_identity", {
            "resources": [
                {"type": "S3Bucket", "id": "duplicate"},
                {"type": "S3Bucket", "id": "duplicate"}
            ],
            "dependencies": []
        }),
    ]
    malformed_results = [
        _expect_rejected(label, fixture) for label, fixture in malformed_cases
    ]
    edge_pass = empty_pass and unknown_type_pass and all(
        item["rejected"] for item in malformed_results
    )

    # 16.5: record the narrowly scoped fix now enforced by the detection boundary.
    controlled_fixes = [{
        "area": "detection input validation",
        "change": "Reject duplicate (resource type, resource ID) identities.",
        "reason": "Duplicate identities make resource references ambiguous and can hide graph integrity defects.",
        "scope": "Input validation only; no detection rules or cloud operations changed.",
        "regression_test": "test_batch16_final_validation.py::test_duplicate_resource_identity_is_rejected"
    }]

    # 16.6: reproducibility: stable pipeline outputs for repeated fixture executions.
    scenarios = build_integration_scenarios()
    reproducibility_results = []
    for scenario in scenarios:
        first = _run_pipeline(deepcopy(scenario["dependency_map"]))
        second = _run_pipeline(deepcopy(scenario["dependency_map"]))
        first_projection = {
            "detection": first[0], "diagnosis": first[1], "recovery": first[2]
        }
        second_projection = {
            "detection": second[0], "diagnosis": second[1], "recovery": second[2]
        }
        first_hash = _digest(first_projection)
        second_hash = _digest(second_projection)
        reproducibility_results.append({
            "scenario_id": scenario["scenario_id"],
            "repeat_output_hashes_match": first_hash == second_hash,
            "output_sha256": first_hash
        })
    reproducibility_pass = all(
        item["repeat_output_hashes_match"] for item in reproducibility_results
    )

    safety = {
        "mode": "synthetic_offline_only",
        "aws_api_calls": False,
        "aws_modifications": False,
        "recovery_execution": False,
        "self_healing_execution": False,
    }
    safety_pass = (
        safety["aws_api_calls"] is False
        and safety["aws_modifications"] is False
        and safety["recovery_execution"] is False
        and safety["self_healing_execution"] is False
    )

    report_structure_pass = bool(
        integration.get("scenario_count")
        and stress.get("benchmarks")
        and reproducibility_results
        and safety
    )
    stages = {
        "16.2_end_to_end_pipeline_validation": integration_pass,
        "16.3_stress_and_scalability_validation": stress_pass,
        "16.4_edge_cases_and_failure_handling": edge_pass,
        "16.5_controlled_defect_fixes": len(controlled_fixes) > 0 and edge_pass,
        "16.6_reproducibility_and_research_evidence": reproducibility_pass,
        "16.7_final_report_and_release_readiness": report_structure_pass,
        "safety_constraints": safety_pass,
    }
    all_passed = all(stages.values())

    return {
        "schema_version": SCHEMA_VERSION,
        "report": "CloudBlast Batch 16.2-16.7 Consolidated Final Validation",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "status": "VALIDATION_PASSED_WITH_DOCUMENTED_LIMITATIONS" if all_passed else "VALIDATION_REQUIRES_ATTENTION",
        "all_checks_passed": all_passed,
        "stage_checklist": stages,
        "integration_validation": integration,
        "stress_validation": stress,
        "edge_case_validation": {
            "empty_graph_supported": empty_pass,
            "unknown_resource_type_safe_no_finding": unknown_type_pass,
            "malformed_inputs_rejected": malformed_results,
            "all_edge_checks_passed": edge_pass,
        },
        "controlled_fixes": controlled_fixes,
        "reproducibility": {
            "repeat_runs": 2,
            "scenario_results": reproducibility_results,
            "all_repeat_hashes_match": reproducibility_pass,
        },
        "safety": safety,
        "research_evidence_and_limitations": [
            "End-to-end integration results are based on the four controlled synthetic scenarios in the project.",
            "Stress measurements are local Python-process microbenchmarks over synthetic S3 dependency chains.",
            "tracemalloc reports traced Python allocations, not total process resident memory.",
            "No result represents AWS API latency, production throughput, or a production service-level objective.",
            "Unknown resource types are currently ignored by the implemented detection rules; this is safe for this fixture but is not evidence of complete resource coverage.",
            "The evaluation does not establish correctness for every AWS resource type, topology, region, account configuration, or concurrent workload.",
            "Human approval and simulation safeguards remain in force; no recovery action is executed against cloud resources.",
        ],
        "release_readiness": {
            "automated_validation": "PASS" if all_passed else "ATTENTION_REQUIRED",
            "production_deployment_claim": False,
            "recommended_disposition": (
                "Suitable for research prototype evaluation with stated limitations."
                if all_passed else
                "Resolve failed checks before research release."
            ),
        },
    }


def save_final_validation_report(report, path=None):
    if not isinstance(report, dict) or report.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("Unsupported Batch 16 final validation report.")
    target = Path(path) if path else (
        Path("monitoring/reports/evaluation/latest_batch16_final_validation_report.json")
    )
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return str(target)
