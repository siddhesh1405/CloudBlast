"""Run the held-out CloudBlast root-cause generalisation experiment."""
import json
from pathlib import Path

from evaluation.generalization_evaluator import run_generalization_evaluation

REPORT_PATH = Path(
    "monitoring/reports/evaluation/latest_generalization_evaluation_report.json"
)


def main():
    print("CloudBlast - Held-Out Root-Cause Generalisation Evaluation")
    print("Mode: SYNTHETIC OFFLINE HELD-OUT EVALUATION")
    print("AWS API calls: NONE")

    report = run_generalization_evaluation()
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    temporary = REPORT_PATH.with_suffix(REPORT_PATH.suffix + ".tmp")
    temporary.write_text(json.dumps(report, indent=2), encoding="utf-8")
    temporary.replace(REPORT_PATH)

    print(f"Scenarios evaluated: {report['scenario_count']}")
    print(f"Labelled diagnosis cases: {report['labelled_case_count']}")
    print(f"Findings evaluated: {report['finding_count']}")
    print("Dataset split: HELD_OUT")

    metrics = report["metrics"]
    for title, prefix in (
        ("Legacy CloudBlast", "legacy_cloudblast"),
        ("Improved CloudBlast", "improved_cloudblast"),
        ("Severity-only baseline", "severity_only"),
    ):
        print(f"\n{title}:")
        print(f"  Top-1 accuracy: {metrics[prefix + '_top_1_accuracy']:.4f}")
        print(f"  Top-3 accuracy: {metrics[prefix + '_top_3_accuracy']:.4f}")
        print(f"  MRR:            {metrics[prefix + '_mrr']:.4f}")
        print(f"  Root recall@3:  {metrics[prefix + '_expected_root_recall_at_3']:.4f}")

    print(f"\nReport saved to: {REPORT_PATH.resolve()}")


if __name__ == "__main__":
    main()
