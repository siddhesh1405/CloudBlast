"""Batch 16.1 baseline validation for CloudBlast.

All checks use local synthetic fixtures. This module does not create AWS clients,
call cloud APIs, or execute recovery actions.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

from evaluation.integration_dataset import (
    build_integration_scenarios,
    build_scalability_map,
)
from evaluation.integration_evaluator import run_integration_evaluation


def _fixture_digest() -> str:
    """Stable digest of scenario definitions, excluding runtime timestamps."""
    payload = json.dumps(
        build_integration_scenarios(), sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def run_final_validation_baseline() -> dict:
    scenarios_first = build_integration_scenarios()
    scenarios_second = build_integration_scenarios()
    fixture_reproducible = _fixture_digest() == hashlib.sha256(
        json.dumps(scenarios_second, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    # Exercise boundary handling without invoking any external service.
    invalid_size_rejected = False
    try:
        build_scalability_map(0)
    except ValueError:
        invalid_size_rejected = True

    integration = run_integration_evaluation(scenarios=scenarios_first)
    integration_ok = bool(
        integration["summary"]["all_scenario_expectations_passed"]
        and integration["summary"]["all_pipeline_integrity_checks_passed"]
        and integration["aws_api_calls"] is False
        and integration["aws_modifications"] is False
        and integration["self_healing_execution"] is False
    )

    checks = {
        "synthetic_fixture_reproducible": fixture_reproducible,
        "invalid_scalability_input_rejected": invalid_size_rejected,
        "integration_scenarios_passed": integration_ok,
        "aws_api_calls_disabled": integration["aws_api_calls"] is False,
        "aws_modifications_disabled": integration["aws_modifications"] is False,
        "self_healing_execution_disabled": integration["self_healing_execution"] is False,
    }
    return {
        "schema_version": 1,
        "batch": "16.1",
        "engine": "CloudBlast Final Validation Baseline",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "synthetic_offline_validation",
        "checks": checks,
        "all_checks_passed": all(checks.values()),
        "fixture_sha256": _fixture_digest(),
        "integration_summary": integration["summary"],
        "scenario_count": integration["scenario_count"],
        "safety": {
            "aws_api_calls": False,
            "aws_modifications": False,
            "recovery_execution": False,
            "self_healing": "disabled",
        },
        "scope_notes": [
            "This is the Batch 16.1 baseline, not the complete Batch 16 release.",
            "Fixtures and integration scenarios are synthetic and run locally.",
            "Performance figures from earlier batches are not reinterpreted as AWS latency.",
            "The baseline does not establish production readiness or production-scale behaviour.",
        ],
    }


def save_final_validation_report(report: dict, output_path: str | Path) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return path
