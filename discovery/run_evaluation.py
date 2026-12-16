"""Run CloudBlast's offline synthetic experimental evaluation."""

from pathlib import Path

from evaluation.evaluation_engine import run_evaluation, save_evaluation_report


BASE_DIR = Path(__file__).resolve().parent
REPORT_PATH = BASE_DIR / "monitoring" / "reports" / "evaluation" / "latest_evaluation_report.json"


def main():
    print("\nCloudBlast - Experimental Evaluation")
    print("Mode: SYNTHETIC OFFLINE EVALUATION")
    print("AWS API calls: NONE")

    report = run_evaluation()
    save_evaluation_report(report, REPORT_PATH)

    metrics = report["metrics"]
    detection = metrics["detection_micro"]
    print(f"\nScenarios evaluated: {report['scenario_count']}")
    print("\nDetection (micro):")
    print(f"  Precision: {detection['precision']:.4f}")
    print(f"  Recall:    {detection['recall']:.4f}")
    print(f"  F1-score:  {detection['f1_score']:.4f}")
    print(f"  Exact scenario matches: {metrics['detection_scenario_exact_matches']}/{report['scenario_count']}")
    print(f"Root-cause top-1 accuracy: {metrics['root_cause_top1_accuracy']}")
    print(f"Impact scenarios evaluated: {metrics['impact_evaluated_scenarios']}")
    print(f"Recovery registry coverage: {metrics['recovery_registry_coverage']:.2%}")
    print(f"Recovery rule mapping accuracy: {metrics['recovery_scenario_rule_mapping_accuracy']:.2%}")
    print(f"\nReport saved to: {REPORT_PATH}")


if __name__ == "__main__":
    main()
