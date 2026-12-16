"""Run synthetic offline scalability benchmarks without invoking recovery code."""
import argparse
import json
from pathlib import Path

from evaluation.performance_evaluator import run_performance_evaluation


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes", nargs="+", type=int, default=[10, 50, 100, 200])
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--output", default="monitoring/reports/evaluation/latest_performance_report.json")
    args = parser.parse_args()
    report = run_performance_evaluation(args.sizes, args.repeats)
    path = Path(args.output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Synthetic performance report written: {path}")
    for row in report["benchmarks"]:
        print(f"resources={row['resource_count']} median_seconds={row['median_stage_timings_seconds']['total_seconds']}")


if __name__ == "__main__":
    main()
