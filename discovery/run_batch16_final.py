"""Run the consolidated CloudBlast Batch 16.2-16.7 final validation."""
from evaluation.final_validation_suite import (
    run_final_validation_suite, save_final_validation_report
)


def main():
    print("CloudBlast - Batch 16.2-16.7 Consolidated Final Validation")
    print("Mode: SYNTHETIC OFFLINE VALIDATION")
    print("AWS API calls: NONE")
    print("Recovery execution: DISABLED")
    print("Self-healing: SIMULATION ONLY")
    report = run_final_validation_suite()
    report_path = save_final_validation_report(report)
    for stage, passed in report["stage_checklist"].items():
        print(f"{'PASS' if passed else 'FAIL'}: {stage}")
    print("Integration scenarios:",
          report["integration_validation"]["scenario_count"])
    print("Stress sizes:", report["stress_validation"]["graph_sizes"])
    print("Reproducibility:", report["reproducibility"]["all_repeat_hashes_match"])
    print("All final validation checks passed:", report["all_checks_passed"])
    print("Release disposition:",
          report["release_readiness"]["recommended_disposition"])
    print("Report:", report_path)
    return 0 if report["all_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
