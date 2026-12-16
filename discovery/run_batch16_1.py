"""Run the CloudBlast Batch 16.1 final-validation baseline."""
from pathlib import Path

from evaluation.final_validation_evaluator import (
    run_final_validation_baseline,
    save_final_validation_report,
)

BASE_DIR = Path(__file__).resolve().parent
REPORT_PATH = BASE_DIR / "monitoring" / "reports" / "evaluation" / "latest_batch16_1_baseline.json"


def main() -> int:
    print("\nCloudBlast - Batch 16.1 Final Validation Baseline")
    print("Mode: SYNTHETIC OFFLINE VALIDATION")
    print("AWS API calls: NONE")
    print("Recovery execution: DISABLED")
    print("Self-healing: SIMULATION ONLY")

    report = run_final_validation_baseline()
    path = save_final_validation_report(report, REPORT_PATH)
    for name, passed in report["checks"].items():
        print(f"{'PASS' if passed else 'FAIL'}: {name}")
    print(f"Integration scenarios: {report['scenario_count']}")
    print(f"All baseline checks passed: {report['all_checks_passed']}")
    print(f"Report: {path}")
    return 0 if report["all_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
