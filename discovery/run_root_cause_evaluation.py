"""Run the legacy-versus-improved root-cause evaluation offline."""
import json
from pathlib import Path

from evaluation.root_cause_evaluator import run_root_cause_evaluation

REPORT_PATH = Path(
    "monitoring/reports/evaluation/latest_root_cause_evaluation_report.json"
)


def main():
    print("CloudBlast - Explainable Root-Cause Ranking Evaluation")
    print("Mode: SYNTHETIC OFFLINE EVALUATION")
    print("AWS API calls: NONE")

    report = run_root_cause_evaluation()
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    temporary = REPORT_PATH.with_suffix(REPORT_PATH.suffix + ".tmp")
    temporary.write_text(json.dumps(report, indent=2), encoding="utf-8")
    temporary.replace(REPORT_PATH)

    print(f"Scenarios evaluated: {report['scenario_count']}")
    print(f"Labelled diagnosis cases: {report['labelled_case_count']}")
    print(f"Findings evaluated: {report['finding_count']}")

    metrics = report["metrics"]
    for title, prefix in (
        ("Legacy CloudBlast", "legacy_cloudblast"),
        ("Improved CloudBlast", "improved_cloudblast"),
        ("Severity-only baseline", "severity_only"),
    ):
        print(f"\\n{title}:")
        print(f"  Top-1 accuracy: {metrics[prefix + '_top_1_accuracy']:.4f}")
        print(f"  Top-3 accuracy: {metrics[prefix + '_top_3_accuracy']:.4f}")
        print(f"  MRR:            {metrics[prefix + '_mrr']:.4f}")
        print(f"  Root recall@3:  {metrics[prefix + '_expected_root_recall_at_3']:.4f}")

    print("\\nDiagnosis group match rates:")
    for strategy, value in report["diagnosis_group_match_rates"].items():
        print(f"  {strategy}: {value:.2%}")
    print(f"\\nReport saved to: {REPORT_PATH.resolve()}")


if __name__ == "__main__":
    main()
