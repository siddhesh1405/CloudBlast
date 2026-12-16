"""Run the synthetic dependency impact evaluation without AWS access."""

import json
from pathlib import Path

from evaluation.impact_evaluator import run_impact_evaluation


REPORT_PATH = Path("monitoring/reports/evaluation/latest_impact_evaluation_report.json")


def main():
    print("\nCloudBlast - Dependency Impact Evaluation")
    print("Mode: SYNTHETIC OFFLINE EVALUATION")
    print("AWS API calls: NONE")

    report = run_impact_evaluation()
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    temporary = REPORT_PATH.with_suffix(REPORT_PATH.suffix + ".tmp")
    temporary.write_text(json.dumps(report, indent=2), encoding="utf-8")
    temporary.replace(REPORT_PATH)

    metrics = report["metrics"]
    print(f"Synthetic scenarios evaluated: {report['scenario_count']}")
    print(f"Root-resource evaluations: {report['root_evaluation_count']}")
    print("\nIndependent expected resource impacts (micro):")
    for name in ("precision", "recall", "f1_score"):
        print(f"  {name.replace('_', ' ').title()}: {metrics['resource_micro'][name]:.4f}")
    print(f"  Resource false positives/negatives: {metrics['resource_micro']['false_positive']}/{metrics['resource_micro']['false_negative']}")
    print(f"  Exact resource matches: {metrics['resource_exact_match_rate']:.2%}")
    print("\nRelationship-and-direction path match (micro):")
    for name in ("precision", "recall", "f1_score"):
        print(f"  {name.replace('_', ' ').title()}: {metrics['path_micro'][name]:.4f}")
    print(f"  Path false positives/negatives: {metrics['path_micro']['false_positive']}/{metrics['path_micro']['false_negative']}")
    print(f"  Exact path matches: {metrics['path_exact_match_rate']:.2%}")
    print("\nDirect-neighbour baseline (micro):")
    for name in ("precision", "recall", "f1_score"):
        print(f"  {name.replace('_', ' ').title()}: {metrics['direct_neighbour_baseline_micro'][name]:.4f}")
    print(f"  Baseline false positives/negatives: {metrics['direct_neighbour_baseline_micro']['false_positive']}/{metrics['direct_neighbour_baseline_micro']['false_negative']}")
    print(f"\nReport saved to: {REPORT_PATH.resolve()}")


if __name__ == "__main__":
    main()
