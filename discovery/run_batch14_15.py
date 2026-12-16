"""Run Batch 14-15 integration, robustness and performance evaluations."""
import json
from pathlib import Path

from evaluation.integration_evaluator import run_integration_evaluation, save_report
from evaluation.performance_evaluator import run_performance_evaluation

BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "monitoring" / "reports" / "evaluation"


def main():
    print("\\nCloudBlast - Batch 14-15 Integration and Performance Evaluation")
    print("Mode: SYNTHETIC OFFLINE EVALUATION")
    print("AWS API calls: NONE")
    print("Self-healing execution: SIMULATION ONLY")

    integration = run_integration_evaluation()
    integration_path = save_report(
        integration, REPORT_DIR / "latest_integration_robustness_report.json"
    )

    performance = run_performance_evaluation()
    performance_path = REPORT_DIR / "latest_performance_report.json"
    performance_path.parent.mkdir(parents=True, exist_ok=True)
    performance_path.write_text(json.dumps(performance, indent=2), encoding="utf-8")

    print(f"\\nIntegration scenarios: {integration['scenario_count']}")
    print("Finding expectations passed: "
          f"{integration['summary']['finding_code_scenarios_passed']}/"
          f"{integration['scenario_count']}")
    print("Recovery mapping expectations passed: "
          f"{integration['summary']['recovery_mapping_scenarios_passed']}/"
          f"{integration['scenario_count']}")
    print("Pipeline integrity checks: "
          f"{integration['summary']['all_pipeline_integrity_checks_passed']}")
    print("Scenario expectations: "
          f"{integration['summary']['all_scenario_expectations_passed']}")
    print(f"Integration report: {integration_path}")

    print("\\nPerformance benchmarks:")
    for item in performance["benchmarks"]:
        print(
            f"  Resources={item['resource_count']}, "
            f"findings={item['finding_count']}, "
            f"median total={item['median_stage_timings_seconds']['total_seconds']:.6f}s, "
            f"peak traced memory={item['median_peak_traced_memory_bytes']} bytes"
        )
    print(f"Performance report: {performance_path}")


if __name__ == "__main__":
    main()
